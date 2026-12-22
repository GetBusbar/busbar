// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The measurement client of DONE statement 5: one black-box method for every serving binary,
//! v1.5.5 included. It is the load generator and the stub of the v1.5.5 baseline (perf-155
//! `loadgen.rs`, `stub.rs`) with the same request bytes, the same timed sections, the same
//! percentile and the same memory reading, extended by the two things the baseline left out:
//! TLS, and a streamed answer.
//!
//! ```text
//! perf-bar stub <port> <threads> <fixture-dir>
//! perf-bar wait <port> [tls]
//! perf-bar keep <label> <threads> <n> <warm> <port> <pid> <route> [tls]
//! perf-bar new  <label> <threads> <n> <warm> <port> <pid> <route> [tls]
//! perf-bar hold <label> <connections> <port> <pid> <route> [tls]
//! perf-bar header
//! perf-bar compare <rows.tsv> <baseline label> <candidate label>
//! perf-bar run <reps> <fixture-dir> <server-dir> [<server-dir> ...]   (rows to stdout; see `run`)
//! ```
//! `keep`: each thread opens ONE connection and sends warm+n requests on it. `new`: each thread
//! sends warm+n requests, each on a NEW connection, and closes it. `hold`: open the connections,
//! hold them idle, read the server's resident memory before, idle, and after one request on each.
//! `route`: `healthz` (GET /healthz, the engine's own) or the path of a request fixture
//! `<route>.request` (see [`Fixture`]). `tls` is `tls:<ca.pem>:<server name>`. `pid` is the
//! server's process id: its user plus system CPU time is read from /proc around the timed section
//! only.
//!
//! A request's time runs from just before connect() (`new`; over TLS that includes the whole
//! handshake) or just before the write (`keep`) to the last byte of the response. `first` is the
//! same start to the first byte of the response body. In `new` and `hold` the destination
//! address rotates over 127.0.0.1 to 127.0.0.200 so closed connections waiting out TIME_WAIT
//! never exhaust the local port range.
//!
//! Every run prints one tab-separated row ([`HEADER`]); times are nanoseconds.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

const HEADER: &str = "label\tmode\troute\ttransport\tthreads\tn_per_thread\tmed_ns\tp99_ns\tmean_ns\tfirst_med_ns\tfirst_p99_ns\tconnect_med_ns\tconnect_p99_ns\tserver_cpu_ns_per_req\tnot_200\tclosed_by_server\trss_before_kib\trss_idle_kib\trss_after_one_request_kib\tper_idle_connection_bytes\tper_used_connection_bytes";

const HEALTHZ: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// A fixture file: the request a route sends (`<route>.request`) or a reply the stub gives
/// (`<name>.reply`). The plane under measurement ships them (its `testing/perf` directory): every
/// protocol shape lives there, perf-bar knows HTTP/1.1 only. The layout is a start line (`POST
/// /path` for a request, `200 OK` for a reply), header lines `name: value`, one empty line and the
/// body, its trailing newlines dropped. Lines end in `\n`; perf-bar writes `\r\n` on the wire and
/// adds `Host` (a request) and `content-length`.
struct Fixture {
    start: String,
    headers: Vec<String>,
    body: String,
}

impl Fixture {
    fn read(path: &std::path::Path) -> Result<Fixture, Fault> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let (head, body) = text
            .split_once("\n\n")
            .ok_or_else(|| format!("{}: no empty line after the headers", path.display()))?;
        let mut lines = head.lines();
        let start = lines
            .next()
            .filter(|line| !line.trim().is_empty())
            .ok_or_else(|| format!("{}: no start line", path.display()))?
            .trim()
            .to_owned();
        Ok(Fixture {
            start,
            headers: lines.map(|line| line.trim().to_owned()).collect(),
            body: body.trim_end_matches('\n').to_owned(),
        })
    }
}

type Fault = Box<dyn std::error::Error + Send + Sync>;

trait Wire: Read + Write + Send {}
impl<T: Read + Write + Send> Wire for T {}

/// Refresh the readiness socket timeout before each underlying I/O, including TLS records.
struct Until {
    tcp: TcpStream,
    deadline: Instant,
}

fn remaining(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

impl Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(Some(remaining(self.deadline)?))?;
        self.tcp.read(buf)
    }
}
impl Write for Until {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

#[derive(Clone)]
struct Tls {
    config: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
}

#[derive(Clone)]
struct Target {
    port: u16,
    tls: Option<Tls>,
}

impl Target {
    fn parse(port: &str, tls: Option<&String>) -> Result<Self, Fault> {
        let tls = match tls {
            None => None,
            Some(spec) => {
                let mut parts = spec.splitn(3, ':');
                let (Some("tls"), Some(ca), Some(name)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err("the transport argument is tls:<ca.pem>:<server name>".into());
                };
                use rustls::pki_types::pem::PemObject;
                let mut roots = rustls::RootCertStore::empty();
                for cert in rustls::pki_types::CertificateDer::pem_file_iter(ca)? {
                    roots.add(cert?)?;
                }
                let mut config = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                config.alpn_protocols = vec![b"http/1.1".to_vec()];
                // A resumed session would hide the handshake the new-connection figure measures.
                config.resumption = rustls::client::Resumption::disabled();
                Some(Tls {
                    config: Arc::new(config),
                    name: rustls::pki_types::ServerName::try_from(name.to_owned())?,
                })
            }
        };
        Ok(Self {
            port: port.parse()?,
            tls,
        })
    }

    fn transport(&self) -> &'static str {
        if self.tls.is_some() {
            "tls"
        } else {
            "plain"
        }
    }

    /// One connection ready for a request, and how long connect() itself took.
    fn open(&self, last: u8) -> Result<(Box<dyn Wire>, u64), Fault> {
        let t0 = Instant::now();
        let tcp = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, last), self.port))?;
        let connect = t0.elapsed().as_nanos() as u64;
        tcp.set_nodelay(true)?;
        self.stream(tcp, connect)
    }

    fn open_until(&self, deadline: Instant) -> Result<Box<dyn Wire>, Fault> {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port);
        let tcp = TcpStream::connect_timeout(&address.into(), remaining(deadline)?)?;
        tcp.set_nodelay(true)?;
        Ok(self.stream(Until { tcp, deadline }, 0)?.0)
    }

    fn stream<S: Wire + 'static>(
        &self,
        tcp: S,
        connect: u64,
    ) -> Result<(Box<dyn Wire>, u64), Fault> {
        match &self.tls {
            None => Ok((Box::new(tcp), connect)),
            Some(tls) => {
                let conn = rustls::ClientConnection::new(tls.config.clone(), tls.name.clone())?;
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                while stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock)?;
                }
                Ok((Box::new(stream), connect))
            }
        }
    }
}

/// A route's name (the row's `route`: `healthz` or the fixture's file stem) and request bytes.
fn request_of(route: &str) -> Result<(String, Vec<u8>), Fault> {
    if route == "healthz" {
        return Ok((route.to_owned(), HEALTHZ.to_vec()));
    }
    let path = std::path::Path::new(route);
    let name = path
        .file_stem()
        .ok_or_else(|| format!("route {route}: healthz or a <route>.request fixture"))?
        .to_string_lossy()
        .into_owned();
    let fixture = Fixture::read(path)?;
    let mut request = format!("{} HTTP/1.1\r\nHost: 127.0.0.1\r\n", fixture.start);
    for header in &fixture.headers {
        request.push_str(header);
        request.push_str("\r\n");
    }
    request.push_str("content-length: ");
    request.push_str(&fixture.body.len().to_string());
    request.push_str("\r\n\r\n");
    request.push_str(&fixture.body);
    Ok((name, request.into_bytes()))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Walk the chunk framing of `body` from `at`, which moves past every whole chunk. True once the
/// terminating chunk and its trailers are in; `None` for a malformed size line.
fn chunks_done(body: &[u8], at: &mut usize) -> Option<bool> {
    while let Some(line) = find(&body[*at..], b"\r\n") {
        let size = std::str::from_utf8(&body[*at..*at + line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(find(&body[*at..], b"\r\n\r\n").is_some());
        }
        let next = (*at + line + 4).checked_add(size)?;
        if next > body.len() {
            break;
        }
        *at = next;
    }
    Some(false)
}

/// Read one response. Returns its status and the instant its first body byte arrived (the end of
/// the read that brought it). A close or reset before a full response, or malformed chunk framing,
/// is status 1, never a panic. A chunked response is complete at its terminating chunk.
fn response(s: &mut dyn Wire, buf: &mut Vec<u8>) -> (u16, Option<Instant>) {
    buf.clear();
    let mut chunk = [0u8; 16384];
    let mut need: Option<usize> = None;
    let mut chunked = false;
    let mut walked = 0usize;
    let mut body_from: Option<usize> = None;
    let mut first: Option<Instant> = None;
    loop {
        if let Some(n) = need {
            if buf.len() >= n {
                break;
            }
        }
        if let (true, Some(from)) = (chunked, body_from) {
            match chunks_done(&buf[from..], &mut walked) {
                Some(true) => break,
                Some(false) => {}
                None => return (1, first),
            }
        }
        let n = match s.read(&mut chunk) {
            Ok(0) | Err(_) => return (1, first),
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if body_from.is_none() {
            if let Some(end) = find(buf, b"\r\n\r\n") {
                body_from = Some(end + 4);
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                if head.contains("transfer-encoding: chunked") {
                    chunked = true;
                } else {
                    let cl = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    need = Some((end + 4).saturating_add(cl));
                }
            }
        }
        if first.is_none() && body_from.is_some_and(|from| buf.len() > from) {
            first = Some(Instant::now());
        }
    }
    let status = buf
        .get(9..12)
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0);
    (status, first)
}

fn cpu_ns(pid: u32) -> Result<Option<u64>, Fault> {
    if pid == 0 {
        return Ok(None);
    }
    let rate: u64 = match std::env::var("PERF_CLK_TCK") {
        Ok(value) => value.parse()?,
        Err(std::env::VarError::NotPresent) => 100,
        Err(error) => return Err(error.into()),
    };
    let path = format!("/proc/{pid}/stat");
    let stat = std::fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))?;
    parse_cpu(&stat, rate)
        .map(Some)
        .map_err(|error| format!("{path}: {error}").into())
}

fn parse_cpu(stat: &str, rate: u64) -> Result<u64, Fault> {
    if rate == 0 {
        return Err("PERF_CLK_TCK must be positive".into());
    }
    let (_, fields) = stat.rsplit_once(')').ok_or("missing process name")?;
    let mut ticks = fields.split_whitespace().skip(11);
    let user = ticks.next().ok_or("missing utime")?.parse::<u64>()?;
    let system = ticks.next().ok_or("missing stime")?.parse::<u64>()?;
    let ns = (u128::from(user) + u128::from(system)) * 1_000_000_000 / u128::from(rate);
    Ok(u64::try_from(ns)?)
}

fn rss_kib(pid: u32) -> Result<u64, Fault> {
    let path = format!("/proc/{pid}/status");
    let status = std::fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))?;
    let mut fields = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .ok_or_else(|| format!("{path}: missing VmRSS"))?
        .split_whitespace();
    let kib = fields.next().ok_or("missing VmRSS value")?.parse()?;
    if fields.next() != Some("kB") {
        return Err(format!("{path}: unexpected VmRSS unit").into());
    }
    Ok(kib)
}

/// The baseline's percentile: the value at rank ceil(n * p).
fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let i = ((sorted.len() as f64) * p).ceil() as usize;
    sorted[i.saturating_sub(1).min(sorted.len() - 1)]
}

#[derive(Default)]
struct Out {
    total: Vec<u64>,
    first: Vec<u64>,
    connect: Vec<u64>,
    bad: u64,
    closed: bool,
}

fn drive(mode: &str, args: &[String]) -> Result<(), Fault> {
    let [label, threads, n, warm, port, pid, route, rest @ ..] = args else {
        return Err("keep|new <label> <threads> <n> <warm> <port> <pid> <route> [tls]".into());
    };
    let (threads, n, warm): (usize, usize, usize) = (threads.parse()?, n.parse()?, warm.parse()?);
    let pid: u32 = pid.parse()?;
    let target = Target::parse(port, rest.first())?;
    let (route, request) = request_of(route)?;
    let request = Arc::new(request);
    let keep = mode == "keep";

    let warmed = Arc::new(Barrier::new(threads + 1));
    let go = Arc::new(Barrier::new(threads + 1));
    let mut handles = Vec::new();
    for t in 0..threads {
        let (target, request) = (target.clone(), Arc::clone(&request));
        let (warmed, go) = (Arc::clone(&warmed), Arc::clone(&go));
        handles.push(std::thread::spawn(move || -> Result<Out, Fault> {
            let mut buf = Vec::with_capacity(65536);
            let mut out = Out::default();
            // A worker that fails before the start line still walks through both barriers, so a
            // failed connection ends the run with its error and never leaves the others waiting.
            if keep {
                let opened: Result<Box<dyn Wire>, Fault> = target.open(1).map(|(mut s, _)| {
                    for _ in 0..warm {
                        if s.write_all(&request).is_err() || response(s.as_mut(), &mut buf).0 == 1 {
                            out.closed = true;
                            break;
                        }
                    }
                    s
                });
                warmed.wait();
                go.wait();
                let mut s = opened?;
                for _ in 0..n {
                    if out.closed {
                        break;
                    }
                    let t0 = Instant::now();
                    let (status, first) = if s.write_all(&request).is_err() {
                        (1, None)
                    } else {
                        response(s.as_mut(), &mut buf)
                    };
                    let end = Instant::now();
                    if status == 1 {
                        out.closed = true;
                        break;
                    }
                    out.total.push((end - t0).as_nanos() as u64);
                    out.first
                        .push((first.unwrap_or(end) - t0).as_nanos() as u64);
                    out.bad += u64::from(status != 200);
                }
            } else {
                let mut one = |i: usize, out: Option<&mut Out>| -> Result<(), Fault> {
                    let last = 1 + ((i + t * 25) % 200) as u8;
                    let t0 = Instant::now();
                    let (mut s, connect) = target.open(last)?;
                    let _ = s.write_all(&request);
                    let (status, first) = response(s.as_mut(), &mut buf);
                    let end = Instant::now();
                    drop(s);
                    if let Some(out) = out {
                        out.total.push((end - t0).as_nanos() as u64);
                        out.first
                            .push((first.unwrap_or(end) - t0).as_nanos() as u64);
                        out.connect.push(connect);
                        out.bad += u64::from(status != 200);
                    }
                    Ok(())
                };
                let warmed_up = (0..warm).try_for_each(|i| one(i, None));
                warmed.wait();
                go.wait();
                warmed_up?;
                for i in 0..n {
                    one(warm + i, Some(&mut out))?;
                }
            }
            Ok(out)
        }));
    }
    warmed.wait();
    let cpu0 = cpu_ns(pid);
    go.wait();
    let mut outs = Vec::with_capacity(threads);
    for handle in handles {
        outs.push(handle.join().map_err(|_| "a client thread panicked")??);
    }
    let cpu_samples = cpu0?.zip(cpu_ns(pid)?);

    let sorted = |pick: fn(&Out) -> &Vec<u64>| {
        let mut all: Vec<u64> = outs.iter().flat_map(|o| pick(o).iter().copied()).collect();
        all.sort();
        all
    };
    let (total, first, connect) = (
        sorted(|o| &o.total),
        sorted(|o| &o.first),
        sorted(|o| &o.connect),
    );
    let reqs = total.len() as u64;
    let mean = total.iter().sum::<u64>() / reqs.max(1);
    let bad: u64 = outs.iter().map(|o| o.bad).sum();
    let closed = outs.iter().filter(|o| o.closed).count();
    println!(
        "{label}\t{mode}\t{route}\t{}\t{threads}\t{n}\t{}\t{}\t{mean}\t{}\t{}\t{}\t{}\t{}\t{bad}\t{closed}\t\t\t\t\t",
        target.transport(),
        pct(&total, 0.50),
        pct(&total, 0.99),
        pct(&first, 0.50),
        pct(&first, 0.99),
        pct(&connect, 0.50),
        pct(&connect, 0.99),
        cpu_samples.map(|(a, b)| b.saturating_sub(a) / reqs.max(1)).map(|v| v.to_string()).unwrap_or_default(),
    );
    // A run in which the server closed a kept connection or answered other than 200 is not a
    // measurement of the route: it fails the run, as an unmeasured figure fails the verdict.
    if bad != 0 || closed != 0 || reqs == 0 {
        return Err(
            format!("{label} {mode} {route}: not_200={bad} closed_by_server={closed}").into(),
        );
    }
    Ok(())
}

/// Idle-connection memory, as the baseline's `hold`: the server's resident memory before, with
/// the connections open and idle for 3 s (over TLS: after the handshake), and 3 s after one
/// request on each.
fn hold(args: &[String]) -> Result<(), Fault> {
    let [label, connections, port, pid, route, rest @ ..] = args else {
        return Err("hold <label> <connections> <port> <pid> <route> [tls]".into());
    };
    let connections: usize = connections.parse()?;
    let pid: u32 = pid.parse()?;
    let target = Target::parse(port, rest.first())?;
    let (route, request) = request_of(route)?;

    let before = rss_kib(pid)?;
    let mut held = Vec::with_capacity(connections);
    for i in 0..connections {
        held.push(target.open(1 + (i % 200) as u8)?.0);
    }
    std::thread::sleep(Duration::from_secs(3));
    let idle = rss_kib(pid)?;
    let mut buf = Vec::new();
    let mut answered = 0usize;
    for s in &mut held {
        if s.write_all(&request).is_ok() && response(s.as_mut(), &mut buf).0 == 200 {
            answered += 1;
        }
    }
    std::thread::sleep(Duration::from_secs(3));
    let used = rss_kib(pid)?;
    let per = |after: u64| after.saturating_sub(before) * 1024 / connections.max(1) as u64;
    println!(
        "{label}\thold\t{route}\t{}\t1\t{connections}\t\t\t\t\t\t\t\t\t{}\t0\t{before}\t{idle}\t{used}\t{}\t{}",
        target.transport(),
        connections - answered,
        per(idle),
        per(used),
    );
    drop(held);
    if answered != connections {
        return Err(format!("{label} hold: {answered} of {connections} answered").into());
    }
    Ok(())
}

fn wait(args: &[String]) -> Result<(), Fault> {
    let [port, rest @ ..] = args else {
        return Err("wait <port> [tls]".into());
    };
    let target = Target::parse(port, rest.first())?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut buf = Vec::new();
    loop {
        if let Ok(mut s) = target.open_until(deadline) {
            if s.write_all(HEALTHZ).is_ok() && response(s.as_mut(), &mut buf).0 == 200 {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(format!("port {port} never answered /healthz").into());
        }
        std::thread::sleep(
            Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

/// THE STUB: the baseline's upstream (each thread accepts a connection and serves it to the end;
/// a request with a body gets the reply its fixtures name, any other gets `ok`).
///
/// The replies are the `<name>.reply` fixtures (see [`Fixture`]) of the fixture directory, the
/// plane's upstream shapes. A reply's `match: <text>` lines are the stub's own and never sent:
/// a body holding any one of them gets that reply. An engine may re-serialise the body it
/// forwards, so a reply lists every spelling it answers (with and without the space a pretty
/// writer puts after a colon, say). A reply without `match:` lines answers any other body. With
/// `transfer-encoding: chunked` the body is a server-sent event list: each event (blocks split
/// by an empty line) goes out as one chunk; else the body goes out whole with its length.
struct Reply {
    matches: Vec<String>,
    bytes: Vec<u8>,
}

impl Reply {
    fn of(fixture: Fixture) -> Reply {
        let mut head = format!("HTTP/1.1 {}\r\n", fixture.start);
        let mut matches = Vec::new();
        let mut chunked = false;
        for header in fixture.headers {
            if let Some(text) = header.strip_prefix("match:") {
                matches.push(text.trim().to_owned());
                continue;
            }
            chunked |= header.eq_ignore_ascii_case("transfer-encoding: chunked");
            head.push_str(&header);
            head.push_str("\r\n");
        }
        if !chunked {
            head.push_str("content-length: ");
            head.push_str(&fixture.body.len().to_string());
            head.push_str("\r\n\r\n");
            head.push_str(&fixture.body);
            return Reply {
                matches,
                bytes: head.into_bytes(),
            };
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        for event in fixture
            .body
            .split("\n\n")
            .map(|event| event.trim_matches('\n'))
            .filter(|event| !event.is_empty())
        {
            // One chunk: the event and the empty line that ends it.
            bytes.extend_from_slice(format!("{:x}\r\n", event.len() + 2).as_bytes());
            bytes.extend_from_slice(event.as_bytes());
            bytes.extend_from_slice(b"\n\n\r\n");
        }
        bytes.extend_from_slice(b"0\r\n\r\n");
        Reply { matches, bytes }
    }

    fn answers(&self, body: &[u8]) -> bool {
        self.matches.is_empty()
            || self
                .matches
                .iter()
                .any(|text| find(body, text.as_bytes()).is_some())
    }
}

/// The `*.reply` fixtures of `dir`, the matching ones first, each group in file-name order.
fn replies_in(dir: &std::path::Path) -> Result<Vec<Reply>, Fault> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "reply")
        {
            paths.push(path);
        }
    }
    if paths.is_empty() {
        return Err(format!("{}: no <name>.reply fixture", dir.display()).into());
    }
    paths.sort();
    let mut replies = Vec::with_capacity(paths.len());
    for path in &paths {
        replies.push(Reply::of(Fixture::read(path)?));
    }
    replies.sort_by_key(|reply| reply.matches.is_empty());
    Ok(replies)
}

const PLAIN: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok";

fn stub(args: &[String]) -> Result<(), Fault> {
    let [port, threads, fixtures] = args else {
        return Err("stub <port> <threads> <fixture-dir>".into());
    };
    let (port, threads): (u16, usize) = (port.parse()?, threads.parse()?);
    let replies = replies_in(std::path::Path::new(fixtures))?;
    serve(stub_listener(port)?, threads, replies)
}

/// The stub's socket: loopback only, as the method is.
fn stub_listener(port: u16) -> Result<TcpListener, Fault> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .map_err(|error| format!("stub port {port}: {error}").into())
}

/// Refuse a port any process listens on. The engine binds with `SO_REUSEPORT`, so a stale engine
/// would share the load with the new one instead of stopping it from booting.
fn port_free(port: u16) -> Result<(), Fault> {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .map(drop)
        .map_err(|error| format!("engine port {port}: {error}").into())
}

/// `len` random bytes in hex.
fn random_hex(len: usize) -> Result<String, Fault> {
    let mut raw = vec![0u8; len];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    Ok(raw.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A new directory in `parent` under an unguessable name, for this user only. A path that already
/// exists is an error, never adopted.
fn private_dir(parent: &std::path::Path) -> Result<std::path::PathBuf, Fault> {
    use std::os::unix::fs::DirBuilderExt;
    let path = parent.join(format!("perf-bar.{}", random_hex(16)?));
    std::fs::DirBuilder::new().mode(0o700).create(&path)?;
    Ok(path)
}

fn serve(listener: TcpListener, threads: usize, replies: Vec<Reply>) -> Result<(), Fault> {
    let replies = Arc::new(replies);
    let mut handles = Vec::new();
    for _ in 0..threads {
        let listener = listener.try_clone()?;
        let replies = Arc::clone(&replies);
        handles.push(std::thread::spawn(move || loop {
            let Ok((mut s, _)) = listener.accept() else {
                continue;
            };
            let _ = s.set_nodelay(true);
            let mut buf = [0u8; 16384];
            let mut have = 0usize;
            'conn: loop {
                let (end, body) = loop {
                    if let Some(end) = find(&buf[..have], b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        // A body larger than the buffer can never be served.
                        if cl > buf.len() {
                            break 'conn;
                        }
                        if have >= end + 4 + cl {
                            break (end + 4 + cl, cl);
                        }
                    }
                    if have == buf.len() {
                        break 'conn;
                    }
                    match s.read(&mut buf[have..]) {
                        Ok(0) | Err(_) => break 'conn,
                        Ok(n) => have += n,
                    }
                };
                let sent = &buf[end - body..end];
                let reply = if body > 0 {
                    replies
                        .iter()
                        .find(|reply| reply.answers(sent))
                        .map_or(PLAIN, |reply| reply.bytes.as_slice())
                } else {
                    PLAIN
                };
                if s.write_all(reply).is_err() {
                    break 'conn;
                }
                buf.copy_within(end..have, 0);
                have -= end;
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
    Ok(())
}

/// A started engine. Dropping it stops the process, on every path out of a run.
struct Engine {
    child: std::process::Child,
    port: String,
    log: std::path::PathBuf,
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run a helper program to its end and return what it printed.
fn run_program(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<String, Fault> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    if let (Some(mut stdin), Some(bytes)) = (child.stdin.take(), input) {
        stdin.write_all(bytes)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{program} failed: {}", said.trim()).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// What one run renders into every server's configuration.
struct Rendered {
    work: std::path::PathBuf,
    admin_secret: String,
    admin_sha256: String,
    stub_port: u16,
}

impl Rendered {
    fn tls(&self) -> std::path::PathBuf {
        self.work.join("tls")
    }

    /// `@RUN@` the run directory, `@STUB_PORT@`, `@ADMIN_SHA256@` and `@TLS@`.
    fn render(&self, template: &std::path::Path, run: &std::path::Path) -> Result<String, Fault> {
        Ok(std::fs::read_to_string(template)
            .map_err(|error| format!("{}: {error}", template.display()))?
            .replace("@RUN@", &run.display().to_string())
            .replace("@STUB_PORT@", &self.stub_port.to_string())
            .replace("@ADMIN_SHA256@", &self.admin_sha256)
            .replace("@TLS@", &self.tls().display().to_string()))
    }

    /// A fresh engine of the server directory `dir` on the configuration template `config`.
    fn start(&self, dir: &std::path::Path, config: &str) -> Result<Engine, Fault> {
        let read = |name: &str| -> Result<String, Fault> {
            Ok(std::fs::read_to_string(dir.join(name))
                .map_err(|error| format!("{}/{name}: {error}", dir.display()))?
                .trim()
                .to_owned())
        };
        let label = dir.file_name().unwrap_or_default().to_string_lossy();
        let run = self.work.join(format!("run-{label}"));
        let _ = std::fs::remove_dir_all(&run);
        std::fs::create_dir_all(&run)?;
        std::fs::write(
            run.join("config.yaml"),
            self.render(&dir.join(config), &run)?,
        )?;
        if dir.join("providers.yaml").exists() {
            std::fs::write(
                run.join("providers.yaml"),
                self.render(&dir.join("providers.yaml"), &run)?,
            )?;
        }
        let log = run.join("engine.log");
        let out = std::fs::File::create(&log)?;
        let port = read("port")?;
        port_free(port.parse()?)?;
        let child = std::process::Command::new(read("bin")?)
            .current_dir(&run)
            .env("BUSBAR_CONFIG", run.join("config.yaml"))
            // The run's admin secret exists only here, in the engine's environment.
            .env("BUSBAR_PERF_ADMIN_SECRET", &self.admin_secret)
            .env("MOCK_KEY", "x")
            .stdout(out.try_clone()?)
            .stderr(out)
            .spawn()?;
        Ok(Engine { child, port, log })
    }
}

/// THE RUNNER of DONE statement 5: `run <reps> <fixture-dir> <server-dir> [<server-dir> ...]`,
/// rows to stdout.
///
/// The fixture directory is the plane's (its `testing/perf` directory on this machine): the
/// `<route>.request` of every route but `healthz` and the `<name>.reply` set the stub answers
/// with (see [`Fixture`] and [`Reply`]). A server directory (`ci/perf/servers/<label>`) describes
/// one engine binary: `bin` (a file holding the path of its release binary on this machine),
/// `port`, `routes` (the routes it can serve, by fixture name, `healthz` included; a binary that
/// cannot serve a route yet lists fewer, and the verdict then reports that route NOT MEASURED),
/// `config.yaml` (a template, see [`Rendered::render`]), optionally `providers.yaml` and
/// `config-tls.yaml` (when present every row is measured over TLS as well, with a certificate
/// made for this run). The directory's name is the row label; the baseline's is `v155`.
///
/// The method and the counts are the v1.5.5 baseline's (perf-155, 18 Nov 2026): loopback, a fresh
/// engine per (route, transport, client thread count), kept-alive then new-connection; per client
/// thread 20,000 kept-alive and 10,000 new at 1 thread, 4,000 and 2,500 at 8 threads, a tenth of
/// that again as warm-up; then, on a fresh engine, 200 warm-up requests of each kind and 2,000
/// connections held for the memory figures. `SMOKE=1` divides every count by 100 for a rehearsal
/// whose numbers mean nothing.
fn run(args: &[String]) -> Result<(), Fault> {
    let usage = "run <reps> <fixture-dir> <server-dir> [<server-dir> ...]";
    let [reps, fixtures, dirs @ ..] = args else {
        return Err(usage.into());
    };
    if dirs.is_empty() {
        return Err(usage.into());
    }
    let fixtures = std::path::Path::new(fixtures);
    let replies = replies_in(fixtures)?;
    let reps: usize = reps.parse()?;
    let smoke = std::env::var("SMOKE").as_deref() == Ok("1");
    let div = if smoke { 100 } else { 1 };
    let (keep_1, new_1, keep_8, new_8) = (20_000 / div, 10_000 / div, 4_000 / div, 2_500 / div);
    let (held, held_warm) = (2_000 / div, 200 / div);

    let stub_port = 18090;
    let listener = stub_listener(stub_port)?;
    let work = private_dir(&std::env::temp_dir())?;
    let admin_secret = random_hex(24)?;
    let digest = run_program("sha256sum", &[], Some(admin_secret.as_bytes()))?;
    let rendered = Rendered {
        admin_sha256: digest
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned(),
        admin_secret,
        stub_port,
        work,
    };
    // This run's certificate: a CA and a leaf for `localhost`, valid two days.
    let tls = rendered.tls();
    std::fs::create_dir_all(&tls)?;
    let at = |name: &str| tls.join(name).display().to_string();
    let curve = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
    ];
    let mut ca = vec!["req", "-x509", "-days", "2", "-subj", "/CN=perf-bar CA"];
    ca.extend(curve);
    let (ca_key, ca_pem, leaf_key, leaf_csr, leaf_pem, san) = (
        at("ca.key"),
        at("ca.pem"),
        at("leaf.key"),
        at("leaf.csr"),
        at("leaf.pem"),
        at("san.cnf"),
    );
    ca.extend([
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        ca_key.as_str(),
        "-out",
        ca_pem.as_str(),
    ]);
    run_program("openssl", &ca, None)?;
    let mut leaf = vec!["req", "-subj", "/CN=localhost"];
    leaf.extend(curve);
    leaf.extend(["-keyout", leaf_key.as_str(), "-out", leaf_csr.as_str()]);
    run_program("openssl", &leaf, None)?;
    std::fs::write(
        &san,
        "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )?;
    run_program(
        "openssl",
        &[
            "x509",
            "-req",
            "-in",
            leaf_csr.as_str(),
            "-CA",
            ca_pem.as_str(),
            "-CAkey",
            ca_key.as_str(),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            san.as_str(),
            "-out",
            leaf_pem.as_str(),
        ],
        None,
    )?;
    let over_tls = format!("tls:{ca_pem}:localhost");

    std::env::set_var("PERF_CLK_TCK", run_program("getconf", &["CLK_TCK"], None)?);
    println!("{HEADER}");
    println!(
        "# host {} cores={} load={}",
        run_program("uname", &["-r"], None)?,
        std::thread::available_parallelism().map_or(0, usize::from),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim(),
    );
    println!(
        "# keep_1={keep_1} new_1={new_1} keep_8={keep_8} new_8={new_8} hold={held} reps={reps} smoke={smoke}"
    );
    for dir in dirs {
        let bin = std::fs::read_to_string(std::path::Path::new(dir).join("bin"))
            .map_err(|error| format!("{dir}/bin: {error}"))?;
        println!(
            "# binary {dir} {}",
            run_program("sha256sum", &[bin.trim()], None)?
        );
    }

    std::thread::spawn(move || {
        if let Err(fault) = serve(listener, 64, replies) {
            eprintln!("perf-bar: the stub ended: {fault}");
        }
    });

    // One fresh engine, answering: or its log's last lines as the error.
    let up = |dir: &std::path::Path, config: &str, tls: Option<&String>| -> Result<Engine, Fault> {
        let mut engine = rendered.start(dir, config)?;
        let mut asked = vec![engine.port.clone()];
        asked.extend(tls.cloned());
        // An answer counts only while the process this run started is alive to have given it.
        let booted = wait(&asked).and_then(|()| match engine.child.try_wait()? {
            Some(status) => Err(format!("it ended: {status}").into()),
            None => Ok(()),
        });
        if let Err(fault) = booted {
            let log = std::fs::read_to_string(&engine.log).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(25).collect();
            return Err(format!(
                "{} did not boot ({fault}):\n{}",
                dir.display(),
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            )
            .into());
        }
        Ok(engine)
    };
    let measure =
        |dir: &std::path::Path, config: &str, tls: Option<&String>| -> Result<(), Fault> {
            let label = dir
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let routes = std::fs::read_to_string(dir.join("routes"))
                .map_err(|error| format!("{}/routes: {error}", dir.display()))?;
            let word = |n: usize| n.to_string();
            for route in routes.split_whitespace() {
                let route = if route == "healthz" {
                    route.to_owned()
                } else {
                    fixtures
                        .join(format!("{route}.request"))
                        .display()
                        .to_string()
                };
                for (threads, keep_n, new_n) in [(1usize, keep_1, new_1), (8, keep_8, new_8)] {
                    let engine = up(dir, config, tls)?;
                    for (mode, n) in [("keep", keep_n), ("new", new_n)] {
                        let mut asked = vec![
                            label.clone(),
                            word(threads),
                            word(n),
                            word(n / 10),
                            engine.port.clone(),
                            engine.child.id().to_string(),
                            route.clone(),
                        ];
                        asked.extend(tls.cloned());
                        drive(mode, &asked)?;
                    }
                }
            }
            // Memory per connection, on a fresh engine, warmed as the baseline's hold job warmed it.
            let engine = up(dir, config, tls)?;
            let target = Target::parse(&engine.port, tls)?;
            let mut buf = Vec::new();
            let (mut kept, _) = target.open(1)?;
            for i in 0..held_warm {
                kept.write_all(HEALTHZ)?;
                let _ = response(kept.as_mut(), &mut buf);
                let (mut fresh, _) = target.open(1 + (i % 200) as u8)?;
                fresh.write_all(HEALTHZ)?;
                let _ = response(fresh.as_mut(), &mut buf);
            }
            drop(kept);
            std::thread::sleep(Duration::from_secs(1));
            let mut asked = vec![
                label,
                word(held),
                engine.port.clone(),
                engine.child.id().to_string(),
                "healthz".to_owned(),
            ];
            asked.extend(tls.cloned());
            hold(&asked)
        };

    let outcome = (|| -> Result<(), Fault> {
        for _ in 0..reps {
            for dir in dirs {
                let dir = std::path::Path::new(dir);
                measure(dir, "config.yaml", None)?;
                if dir.join("config-tls.yaml").exists() {
                    measure(dir, "config-tls.yaml", Some(&over_tls))?;
                }
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&rendered.work);
    outcome?;
    println!("# MEASURE-DONE");
    Ok(())
}

/// THE VERDICT of DONE statement 5: `compare <rows.tsv> <baseline label> <candidate label>`.
///
/// For every (mode, route, transport, client threads) and every measured quantity the
/// candidate's MIDDLE repetition is set beside the baseline's middle and worst repetitions:
/// `PASS` the candidate's middle is no worse than the baseline's middle; `PASS*` it is worse than
/// the baseline's middle but no worse than the baseline's own worst repetition in this run
/// (inside the spread the baseline showed on this machine: listed apart so the owner sees every
/// one; no tolerance is added anywhere); `FAIL` worse than every repetition of the baseline;
/// `NOT MEASURED` the baseline has the row and the candidate does not, which is never a pass.
/// Quantities: `med_ns p99_ns first_med_ns server_cpu_ns_per_req` of keep and new rows, and
/// `per_idle_connection_bytes per_used_connection_bytes` of hold rows. `Ok(true)`: nothing failed
/// and nothing is unmeasured.
fn compare(args: &[String]) -> Result<bool, Fault> {
    let [rows, base, cand] = args else {
        return Err("compare <rows.tsv> <baseline label> <candidate label>".into());
    };
    let rows = std::fs::read_to_string(rows)?;
    compare_rows(&rows, base, cand)
}

fn compare_rows(rows: &str, base: &str, cand: &str) -> Result<bool, Fault> {
    use std::collections::BTreeMap;
    if base == cand {
        return Err("baseline and candidate labels must differ".into());
    }
    let names: Vec<&str> = HEADER.split('\t').collect();
    let column = |name: &str| {
        names
            .iter()
            .position(|n| *n == name)
            .expect("a header column")
    };
    let timed = ["med_ns", "p99_ns", "first_med_ns", "server_cpu_ns_per_req"];
    let held = ["per_idle_connection_bytes", "per_used_connection_bytes"];
    // (mode, route, transport, threads, quantity) -> (baseline values, candidate values)
    type Key = (String, String, String, String, &'static str);
    let mut seen: BTreeMap<Key, (Vec<u64>, Vec<u64>)> = BTreeMap::new();
    for line in rows.lines() {
        if line.starts_with('#') || line.starts_with("label\t") {
            continue;
        }
        let field: Vec<&str> = line.split('\t').collect();
        let (Some(&label), Some(mode)) = (field.first(), field.get(1)) else {
            continue;
        };
        if label != base && label != cand {
            continue;
        }
        let quantities: &[&'static str] = match *mode {
            "keep" | "new" => &timed,
            "hold" => &held,
            _ => continue,
        };
        for outcome in ["not_200", "closed_by_server"] {
            if field
                .get(column(outcome))
                .and_then(|s| s.parse::<u64>().ok())
                != Some(0)
            {
                return Err(format!("{label} {mode}: invalid or failed {outcome}").into());
            }
        }
        for quantity in quantities {
            let value = field
                .get(column(quantity))
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or_else(|| format!("{label} {mode}: missing or invalid {quantity}"))?;
            let key = (
                (*mode).to_owned(),
                field.get(2).copied().unwrap_or_default().to_owned(),
                field.get(3).copied().unwrap_or_default().to_owned(),
                field.get(4).copied().unwrap_or_default().to_owned(),
                *quantity,
            );
            let entry = seen.entry(key).or_default();
            if label == base {
                entry.0.push(value);
            } else {
                entry.1.push(value);
            }
        }
    }
    if !seen.values().any(|(baseline, _)| !baseline.is_empty()) {
        return Err(format!("no measurements for baseline {base}").into());
    }
    // The middle repetition: the value at rank ceil(n / 2) of the sorted repetitions.
    let middle = |values: &mut Vec<u64>| {
        values.sort();
        values[(values.len() + 1) / 2 - 1]
    };
    println!(
        "mode\troute\ttransport\tthreads\tquantity\t{base}_middle\t{base}_worst\t{cand}_middle\tverdict"
    );
    let mut met = true;
    for ((mode, route, transport, threads, quantity), (mut theirs, mut ours)) in seen {
        // A row only the candidate has sets no bar: it is not printed and decides nothing.
        if theirs.is_empty() {
            continue;
        }
        let (bar, worst) = (
            middle(&mut theirs),
            *theirs.iter().max().expect("not empty"),
        );
        let (shown, verdict) = if ours.is_empty() {
            met = false;
            (String::new(), "NOT MEASURED")
        } else {
            let got = middle(&mut ours);
            let verdict = if got <= bar {
                "PASS"
            } else if got <= worst {
                "PASS*"
            } else {
                met = false;
                "FAIL"
            };
            (got.to_string(), verdict)
        };
        println!(
            "{mode}\t{route}\t{transport}\t{threads}\t{quantity}\t{bar}\t{worst}\t{shown}\t{verdict}"
        );
    }
    Ok(met)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.first().map(String::as_str) {
        Some("stub") => stub(&args[1..]),
        Some("wait") => wait(&args[1..]),
        Some(mode @ ("keep" | "new")) => drive(mode, &args[1..]),
        Some("hold") => hold(&args[1..]),
        Some("header") => {
            println!("{HEADER}");
            Ok(())
        }
        Some("run") => run(&args[1..]),
        Some("compare") => compare(&args[1..]).and_then(|met| {
            if met {
                Ok(())
            } else {
                Err("the bar is not met: see the FAIL and NOT MEASURED rows".into())
            }
        }),
        _ => {
            Err("perf-bar stub|wait|keep|new|hold|header|compare (see the head of main.rs)".into())
        }
    };
    if let Err(fault) = done {
        eprintln!("perf-bar: {fault}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_process_stats_and_clock_rates_are_errors() {
        assert!(parse_cpu("15 (fixture) S", 100).is_err());
        assert!(parse_cpu("15 (fixture) S", 0).is_err());
        let stat = "15 (fixture worker) S 0 0 0 0 0 0 0 0 0 0 2 3";
        assert_eq!(parse_cpu(stat, 100).unwrap(), 50_000_000);
    }

    #[test]
    fn empty_and_candidate_only_rows_cannot_establish_a_baseline() {
        assert!(compare_rows(HEADER, "base", "candidate").is_err());
        let row = "candidate\tkeep\thealthz\tplain\t1\t1\t5\t6\t5\t5\t6\t1\t1\t2\t0\t0";
        assert!(compare_rows(row, "base", "candidate").is_err());
        let both = format!("{}\n{row}", row.replace("candidate", "base"));
        assert!(compare_rows(&both, "base", "candidate").unwrap());
        assert!(
            compare_rows(&both.replace("\t2\t0\t0", "\t2\t1\t0"), "base", "candidate").is_err()
        );
    }

    #[test]
    fn expired_readiness_budget_is_a_timeout() {
        assert_eq!(
            remaining(Instant::now()).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn listeners_are_loopback_and_a_held_port_is_refused() {
        let stub = stub_listener(0).unwrap().local_addr().unwrap();
        assert!(stub.ip().is_loopback());
        let held = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(port_free(port).is_err());
        drop(held);
        assert!(port_free(port).is_ok());
        let held = stub_listener(0).unwrap();
        assert!(stub_listener(held.local_addr().unwrap().port()).is_err());
    }

    #[test]
    fn a_work_directory_is_new_private_and_not_named_by_the_process() {
        use std::os::unix::fs::PermissionsExt;
        let parent = std::env::temp_dir();
        let (one, two) = (private_dir(&parent).unwrap(), private_dir(&parent).unwrap());
        let mode = std::fs::metadata(&one).unwrap().permissions().mode();
        std::fs::remove_dir(&one).unwrap();
        std::fs::remove_dir(&two).unwrap();
        assert_ne!(one, two);
        assert_ne!(one, parent.join(format!("perf-bar.{}", std::process::id())));
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn chunk_framing_is_walked_with_extensions_and_trailers() {
        let done = |body: &[u8]| chunks_done(body, &mut 0);
        assert_eq!(done(b"2;x=y\r\nok\r\n0\r\nt: v\r\n\r\n"), Some(true));
        assert_eq!(done(b"2\r\nok\r\n0\r\nt: v\r\n"), Some(false));
        assert_eq!(done(b"zz\r\n"), None);
        assert_eq!(done(b"ffffffffffffffff\r\n"), None);
    }

    struct Fix1Script(std::collections::VecDeque<&'static [u8]>);

    impl Read for Fix1Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let part = self.0.pop_front().unwrap_or_default();
            buf[..part.len()].copy_from_slice(part);
            Ok(part.len())
        }
    }

    impl Write for Fix1Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn fix1_a_chunked_response_ends_at_its_terminating_chunk_only() {
        let cases: [([&'static [u8]; 2], &[u8]); 2] = [
            // A header block that ends in `0`, then the whole body.
            (
                [
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nx-ratelimit-remaining: 0\r\n\r\n",
                    b"2\r\nok\r\n0\r\n\r\n",
                ],
                b"\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            ),
            // Chunk data that reads like the terminating chunk at the end of a read.
            (
                [
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\n0\r\n\r\n",
                    b"\r\n0\r\n\r\n",
                ],
                b"5\r\n0\r\n\r\n\r\n0\r\n\r\n",
            ),
        ];
        for (reads, ending) in cases {
            let mut wire = Fix1Script(reads.into());
            let mut buf = Vec::new();
            let (status, first) = response(&mut wire, &mut buf);
            assert_eq!(status, 200);
            assert!(first.is_some(), "a body byte was seen");
            assert!(buf.ends_with(ending), "{}", String::from_utf8_lossy(&buf));
        }
    }

    #[test]
    fn fix1_a_huge_content_length_does_not_end_the_stub() {
        let dir = std::env::temp_dir().join(format!("perf-bar-fix1-stub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("any.reply"), "200 OK\n\nok\n").unwrap();
        let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let args = [port.to_string(), "1".into(), dir.display().to_string()];
        std::thread::spawn(move || stub(&args).map_err(|fault| fault.to_string()));
        let connect = || {
            for _ in 0..200 {
                if let Ok(tcp) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
                    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                    return tcp;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("the stub does not listen");
        };
        let mut huge = connect();
        huge.write_all(b"POST / HTTP/1.1\r\ncontent-length: 18446744073709551615\r\n\r\n")
            .unwrap();
        assert_eq!(huge.read(&mut [0u8; 1]).unwrap(), 0, "the stub closes it");
        let mut next = connect();
        next.write_all(HEALTHZ).unwrap();
        assert_eq!(response(&mut next, &mut Vec::new()).0, 200);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fix1_an_engine_is_not_started_on_a_held_port() {
        let dir = std::env::temp_dir().join(format!("perf-bar-fix1-held-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let held = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = held.local_addr().unwrap().port().to_string();
        for (name, text) in [("bin", "true"), ("port", port.as_str()), ("config.yaml", "")] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let rendered = Rendered {
            work: dir.join("work"),
            admin_secret: String::new(),
            admin_sha256: String::new(),
            stub_port: 0,
        };
        let started = rendered.start(&dir, "config.yaml").is_ok();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!started, "another process holds port {port}");
    }
}
