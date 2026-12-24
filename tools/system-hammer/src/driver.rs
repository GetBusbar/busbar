// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The load driver: HTTP/1.1 keep-alive or h2c (prior knowledge) clients, closed-loop (N
//! concurrent requests) or open-loop (fixed arrival rate), with a warmup phase, HDR latency
//! histograms, per-second throughput windows and error accounting by status.
//!
//! Design rules, all for "the driver is never the bottleneck":
//! * one hyper client connection per worker (h1) or `h2_inflight` workers per connection (h2), no
//!   shared connection set, no per-request allocation beyond the request head hyper needs;
//! * every worker owns its histogram and window counters; they are merged once at the end;
//! * request heads (URI, header map) and bodies (`Bytes`) are built once and cloned per send;
//! * open-loop arrivals come from one pacing thread that releases semaphore permits at the
//!   scheduled instants; latency is measured from the SCHEDULED start, so a stalled gateway shows
//!   up as latency rather than as a silently lower offered rate (no coordinated omission).

use crate::search::memfind;
use bytes::Bytes;
use hdrhistogram::Histogram;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

/// Wire protocol to the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    H1,
    H2c,
}

/// One request the driver sends.
#[derive(Debug, Clone)]
pub struct Req {
    pub method: Method,
    /// Path and query.
    pub path: String,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    pub expect_status: u16,
    /// Bytes each response with `expect_status` must contain; every such body is checked. A miss
    /// counts as `body_miss` only for a request started in the measured window; warmup and later
    /// misses are only logged.
    pub expect_contains: Option<Vec<u8>>,
    /// A hosted credential form to begin before every send: a GET of this path (the sign-in page of
    /// one method) answers the login cookie and the form's `__state`; the request then carries the
    /// cookie and its body's `{STATE}` is that state. Each send is one whole login: the state is
    /// single-use, so it cannot be fixed in the scenario.
    pub form_begin: Option<String>,
    /// Relative weight in the case's mix.
    pub weight: u32,
    /// Signs each send (its date, its message id): a credential that is a signature over the
    /// request itself (an AWS V4 signature, a signed delivery).
    pub sign: Option<Arc<crate::sign::Signer>>,
}

/// The traffic shape.
#[derive(Debug, Clone, Copy)]
pub enum Shape {
    /// `concurrency` requests always in flight.
    Closed { concurrency: usize },
    /// `rate` arrivals per second, at most `connections` in flight.
    Open { rate: f64, connections: usize },
}

impl Shape {
    pub fn describe(&self) -> String {
        match self {
            Shape::Closed { concurrency } => format!("c={concurrency}"),
            Shape::Open { rate, connections } => format!("{rate:.0}/s (<= {connections} conns)"),
        }
    }
}

/// Everything one driver run needs.
#[derive(Clone)]
pub struct Plan {
    pub addr: SocketAddr,
    pub proto: Proto,
    pub reqs: Vec<Req>,
    pub shape: Shape,
    /// Sends start at `start`; requests that start before `start + warmup` are not recorded.
    pub start: Instant,
    pub warmup: Duration,
    pub measure: Duration,
    pub timeout: Duration,
    /// h2c: in-flight requests per connection.
    pub h2_inflight: usize,
}

impl Plan {
    pub fn measure_start(&self) -> Instant {
        self.start + self.warmup
    }
    pub fn end(&self) -> Instant {
        self.start + self.warmup + self.measure
    }
}

/// What a run measured: every request whose (scheduled) start is inside the measured window,
/// however late it completes (no coordinated omission).
#[derive(Debug)]
pub struct Outcome {
    /// Request latency, nanoseconds (open loop: from the scheduled start).
    pub latency: Histogram<u64>,
    /// Time to the first body chunk, nanoseconds.
    pub first_byte: Histogram<u64>,
    pub ok: u64,
    /// Failures by cause: `status 503`, `io`, `timeout`, `body`.
    /// [`crate::capacity::ERROR`] is counted whenever it is met, the warmup included; the rest only in
    /// the measured window.
    pub errors: BTreeMap<String, u64>,
    /// First unexpected response per HTTP status: static route label and allowlisted error kind.
    pub status_samples: BTreeMap<u16, String>,
    /// Successful requests per one-second window of the measured phase, by start.
    pub windows: Vec<u64>,
    /// Successful body finishes per measured second, by actual completion time.
    /// Warmup starts may finish here; finishes at or after the end are excluded.
    pub completed_windows: Vec<u64>,
    pub measured: Duration,
    /// Bodies checked against `expect_contains` in the measured window, and those that missed.
    pub body_total: u64,
    pub body_miss: u64,
}

impl Outcome {
    fn new(windows: usize) -> Self {
        Self {
            latency: hist(),
            first_byte: hist(),
            ok: 0,
            errors: BTreeMap::new(),
            status_samples: BTreeMap::new(),
            windows: vec![0; windows],
            completed_windows: vec![0; windows],
            measured: Duration::ZERO,
            body_total: 0,
            body_miss: 0,
        }
    }

    fn merge(&mut self, o: Local) {
        let _ = self.latency.add(&o.latency);
        let _ = self.first_byte.add(&o.first_byte);
        self.ok += o.ok;
        for (k, v) in o.errors {
            *self.errors.entry(k).or_insert(0) += v;
        }
        for (i, w) in o.windows.iter().enumerate() {
            if let Some(slot) = self.windows.get_mut(i) {
                *slot += u64::from(*w);
            }
        }
        self.body_total += o.body_total;
        self.body_miss += o.body_miss;
        for (slot, completed) in self.completed_windows.iter_mut().zip(o.completed_windows) {
            *slot += completed;
        }
    }

    /// Merge a joined worker; a panicked worker is counted under `worker panic` rather than
    /// dropped, and its message is returned for `first_error`.
    fn merge_join(&mut self, r: Result<Local, tokio::task::JoinError>) -> Option<String> {
        match r {
            Ok(local) => {
                self.merge(local);
                None
            }
            Err(_) => {
                *self.errors.entry("worker panic".into()).or_insert(0) += 1;
                Some("worker panic".into())
            }
        }
    }

    pub fn rps(&self) -> f64 {
        if self.measured.is_zero() {
            return 0.0;
        }
        self.ok as f64 / self.measured.as_secs_f64()
    }
}

/// 1 ns .. 10 min at 3 significant digits.
pub fn hist() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 600_000_000_000, 3).expect("valid histogram bounds")
}

/// One worker's private tallies.
struct Local {
    latency: Histogram<u64>,
    first_byte: Histogram<u64>,
    ok: u64,
    errors: BTreeMap<String, u64>,
    windows: Vec<u32>,
    completed_windows: Vec<u64>,
    body_total: u64,
    body_miss: u64,
}

impl Local {
    fn new(windows: usize) -> Self {
        Self {
            latency: hist(),
            first_byte: hist(),
            ok: 0,
            errors: BTreeMap::new(),
            windows: vec![0; windows],
            completed_windows: vec![0; windows],
            body_total: 0,
            body_miss: 0,
        }
    }
    fn error(&mut self, what: String) {
        *self.errors.entry(what).or_insert(0) += 1;
    }
}

/// A request with its head prepared once.
struct Prepared {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    expect_status: u16,
    expect_contains: Option<Vec<u8>>,
    /// The signer and what it signs over: the authority and the path as sent.
    sign: Option<(Arc<crate::sign::Signer>, String, String)>,
    /// The form to begin first (see [`Req::form_begin`]).
    begin: Option<Begin>,
}

/// The request that begins a hosted credential form.
struct Begin {
    uri: Uri,
    headers: HeaderMap,
}

/// A request path the driver sends as written: an absolute path with an optional query.
pub fn check_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("bad path {path:?}: not an absolute path"));
    }
    http::uri::PathAndQuery::try_from(path)
        .map(drop)
        .map_err(|e| format!("bad path {path:?}: {e}"))
}

fn prepare(plan: &Plan) -> Result<Vec<Prepared>, String> {
    let authority = plan.addr.to_string();
    // h1 sends the origin form (the authority goes in `host`); h2c the absolute form, whose
    // authority becomes `:authority`.
    let uri_of = |path: &str| -> Result<Uri, String> {
        match plan.proto {
            Proto::H1 => Uri::builder(),
            Proto::H2c => Uri::builder().scheme("http").authority(authority.as_str()),
        }
        .path_and_query(path)
        .build()
        .map_err(|e| format!("bad path {path:?}: {e}"))
    };
    let head_of = || {
        let mut headers = HeaderMap::new();
        if plan.proto == Proto::H1 {
            headers.insert(
                http::header::HOST,
                HeaderValue::from_str(&authority).expect("authority is a header value"),
            );
        }
        headers
    };
    // The mix: each request repeated `weight` times, interleaved deterministically.
    let mut order: Vec<usize> = Vec::new();
    let max_w = plan.reqs.iter().map(|r| r.weight.max(1)).max().unwrap_or(1);
    for round in 0..max_w {
        for (i, r) in plan.reqs.iter().enumerate() {
            if round < r.weight.max(1) {
                order.push(i);
            }
        }
    }
    order
        .into_iter()
        .map(|i| -> Result<Prepared, String> {
            let r = &plan.reqs[i];
            check_path(&r.path)?;
            let uri = uri_of(&r.path)?;
            let begin = match &r.form_begin {
                Some(path) => {
                    check_path(path)?;
                    Some(Begin {
                        uri: uri_of(path)?,
                        headers: head_of(),
                    })
                }
                None => None,
            };
            let mut headers = head_of();
            for (k, v) in &r.headers {
                headers.append(k.clone(), v.clone());
            }
            Ok(Prepared {
                method: r.method.clone(),
                uri,
                headers,
                body: r.body.clone(),
                expect_status: r.expect_status,
                expect_contains: r.expect_contains.clone(),
                sign: r
                    .sign
                    .as_ref()
                    .map(|s| (s.clone(), authority.clone(), r.path.clone())),
                begin,
            })
        })
        .collect()
}

type Body = Full<Bytes>;

enum Sender {
    H1(hyper::client::conn::http1::SendRequest<Body>),
    H2(hyper::client::conn::http2::SendRequest<Body>),
}

/// One connection, its handshake included, within `limit`.
async fn connect(addr: SocketAddr, proto: Proto, limit: Duration) -> std::io::Result<Sender> {
    tokio::time::timeout(limit, dial(addr, proto)).await?
}

async fn dial(addr: SocketAddr, proto: Proto) -> std::io::Result<Sender> {
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    let io = TokioIo::new(stream);
    match proto {
        Proto::H1 => {
            let (send, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(io)
                .await
                .map_err(std::io::Error::other)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Sender::H1(send))
        }
        Proto::H2c => {
            let (send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(4 << 20)
                .initial_connection_window_size(16 << 20)
                .max_concurrent_reset_streams(1024)
                .handshake(io)
                .await
                .map_err(std::io::Error::other)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(Sender::H2(send))
        }
    }
}

impl Sender {
    fn clone_h2(&self) -> Option<Sender> {
        match self {
            Sender::H2(s) => Some(Sender::H2(s.clone())),
            Sender::H1(_) => None,
        }
    }
}

/// The result of one exchange.
struct Exchange {
    status: u16,
    first_byte: Option<Instant>,
    body: Option<Vec<u8>>,
}

/// The login cookie of core's hosted sign-in.
const LOGIN_COOKIE: &str = "__Host-busbar_login";

/// The placeholder of a form request's body that becomes the begun form's `__state`.
const STATE_PLACEHOLDER: &str = "{STATE}";

/// What beginning a hosted credential form answered: the cookie to send back and the form's state.
#[derive(Debug)]
struct FormStart {
    cookie: HeaderValue,
    state: String,
}

/// Read the begun form: the login cookie out of the `Set-Cookie` values and the `__state` field
/// out of the page.
fn parse_form(set_cookies: &[String], page: &[u8]) -> Result<FormStart, String> {
    let pair = set_cookies
        .iter()
        .filter_map(|c| c.split(';').next())
        .map(str::trim)
        .find(|pair| {
            pair.split_once('=')
                .is_some_and(|(name, value)| name == LOGIN_COOKIE && !value.is_empty())
        })
        .ok_or("login form: no login cookie")?;
    let page = std::str::from_utf8(page).map_err(|_| "login form: page is not text")?;
    let state = page
        .split_once("name=\"__state\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(state, _)| state)
        .filter(|state| !state.is_empty())
        .ok_or("login form: no __state field")?;
    Ok(FormStart {
        cookie: HeaderValue::from_str(pair).map_err(|e| format!("login form: cookie: {e}"))?,
        state: state.to_string(),
    })
}

/// `body` with the state placeholder replaced (a body that is not text is sent as it is).
fn with_state(body: &Bytes, state: &str) -> Bytes {
    match std::str::from_utf8(body) {
        Ok(text) if text.contains(STATE_PLACEHOLDER) => {
            Bytes::from(text.replace(STATE_PLACEHOLDER, state))
        }
        _ => body.clone(),
    }
}

async fn send(
    sender: &mut Sender,
    req: Request<Body>,
) -> Result<http::Response<hyper::body::Incoming>, hyper::Error> {
    match sender {
        Sender::H1(s) => {
            s.ready().await?;
            s.send_request(req).await
        }
        Sender::H2(s) => {
            s.ready().await?;
            s.send_request(req).await
        }
    }
}

/// GET the form: its start, or why it did not start (an answer of the wrong kind, not a transport
/// error).
async fn begin_form(
    sender: &mut Sender,
    begin: &Begin,
) -> Result<Result<FormStart, String>, hyper::Error> {
    let mut req = Request::new(Full::new(Bytes::new()));
    *req.uri_mut() = begin.uri.clone();
    *req.headers_mut() = begin.headers.clone();
    let resp = send(sender, req).await?;
    let status = resp.status().as_u16();
    let cookies: Vec<String> = resp
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect();
    let page = resp.into_body().collect().await?.to_bytes();
    if status != 200 {
        return Ok(Err(format!("login form: status {status}")));
    }
    Ok(parse_form(&cookies, &page))
}

async fn exchange(
    sender: &mut Sender,
    p: &Prepared,
    collect: bool,
) -> Result<Exchange, hyper::Error> {
    let mut req = Request::new(Full::new(p.body.clone()));
    *req.method_mut() = p.method.clone();
    *req.uri_mut() = p.uri.clone();
    *req.headers_mut() = p.headers.clone();
    let mut body = p.body.clone();
    if let Some(begin) = &p.begin {
        match begin_form(sender, begin).await? {
            Ok(form) => {
                body = with_state(&p.body, &form.state);
                *req.body_mut() = Full::new(body.clone());
                req.headers_mut().insert(http::header::COOKIE, form.cookie);
            }
            // Counted as a wrong status (0) with the reason as the body.
            Err(why) => {
                return Ok(Exchange {
                    status: 0,
                    first_byte: None,
                    body: Some(why.into_bytes()),
                })
            }
        }
    }
    // The signature covers the body as sent, so it is made after the form's state is in.
    if let Some((signer, authority, path)) = &p.sign {
        signer.apply(authority, p.method.as_str(), path, req.headers_mut(), &body);
    }
    let resp = send(sender, req).await?;
    let status = resp.status().as_u16();
    let mut body = resp.into_body();
    let mut out = Exchange {
        status,
        first_byte: None,
        // A wrong status keeps its body for the error report.
        body: (collect || status != p.expect_status).then(Vec::new),
    };
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(d) = frame.data_ref() {
            if out.first_byte.is_none() {
                out.first_byte = Some(Instant::now());
            }
            if let Some(b) = out.body.as_mut() {
                if b.len() < 4 << 20 {
                    b.extend_from_slice(d);
                }
            }
        }
    }
    Ok(out)
}

struct Ctx {
    plan: Plan,
    reqs: Vec<Prepared>,
    windows: usize,
    /// Open loop: arrival permits and the arrival counter.
    permits: Option<Arc<Semaphore>>,
    arrivals: AtomicU64,
    rate: f64,
    seq: AtomicU64,
    first_error: std::sync::OnceLock<String>,
    failure_503: Option<crate::failure_drain::Signal>,
    // Successful traffic pays nothing; an already observed status takes no lock
    // or allocation. A 502 must remain visible when a 503 happened first.
    status_samples: [std::sync::OnceLock<String>; 600],
    /// h2c: one connection slot per group of `h2_inflight` workers, the only place an h2c worker
    /// gets a connection from (a dead one is redialled once for its whole group).
    h2: Vec<tokio::sync::Mutex<Option<Sender>>>,
}

fn response_sample(p: &Prepared, status: u16, body: &[u8]) -> String {
    let route = match p.uri.path() {
        "/api/v1/admin/keys" => "admin_keys",
        path if path.starts_with("/api/v1/admin/") => "admin",
        path if path.starts_with("/v1/") => "v1",
        path if path.starts_with("/v1beta/") => "v1beta",
        _ => "other",
    };
    let method = match p.method.as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    };
    let kind = if status == 0 && p.begin.is_some() {
        // Only the local form preflight can produce status zero. Do not copy its
        // cookie, state, page or transport error into a diagnostic.
        "login_form"
    } else if crate::capacity::refused(status, Some(body)) {
        "capacity"
    } else {
        let parsed =
            serde_json::from_slice::<serde_json::Value>(&body[..body.len().min(4096)]).ok();
        ["/error/reason", "/error/code", "/error/type", "/code"]
            .iter()
            .filter_map(|path| parsed.as_ref()?.pointer(path)?.as_str())
            .find_map(|value| match value {
                "unavailable" => Some("unavailable"),
                "bad_gateway" => Some("bad_gateway"),
                "rate_limited" => Some("rate_limited"),
                "mutation_budget" => Some("mutation_budget"),
                "durability_unavailable" => Some("durability_unavailable"),
                "service_unavailable" => Some("service_unavailable"),
                "internal" => Some("internal"),
                "server_error" => Some("server_error"),
                "upstream_error" => Some("upstream_error"),
                "INVALID_AGENT_RESPONSE" => Some("invalid_agent_response"),
                _ => None,
            })
            .unwrap_or("unclassified")
    };
    format!("{method} {route} -> status {status} ({kind})")
}

impl Ctx {
    fn record(
        &self,
        local: &mut Local,
        started: Instant,
        done: Instant,
        result: Result<Result<Exchange, hyper::Error>, tokio::time::error::Elapsed>,
        p: &Prepared,
    ) -> bool {
        let ms = self.plan.measure_start();
        let in_window = started >= ms && started < self.plan.end();
        let mut healthy = true;
        // `Some(hit)` when the body was checked against `expect_contains`.
        let mut checked: Option<bool> = None;
        let verdict: Result<Exchange, String> = match result {
            Err(_) => {
                healthy = false;
                Err("timeout".into())
            }
            Ok(Err(_)) => {
                healthy = false;
                self.note_error(|| "io".into());
                Err("io".into())
            }
            Ok(Ok(x)) if x.status != p.expect_status => {
                let st = x.status;
                if let Some(sample) = self.status_samples.get(usize::from(st)) {
                    sample.get_or_init(|| {
                        if st == 503 {
                            if let Some(signal) = &self.failure_503 {
                                signal.notify();
                            }
                        }
                        response_sample(p, st, x.body.as_deref().unwrap_or_default())
                    });
                }
                self.note_error(|| response_sample(p, st, x.body.as_deref().unwrap_or_default()));
                Err(if crate::capacity::refused(st, x.body.as_deref()) {
                    crate::capacity::ERROR.into()
                } else {
                    format!("status {st}")
                })
            }
            Ok(Ok(x)) => {
                if let (Some(b), Some(want)) = (&x.body, &p.expect_contains) {
                    checked = Some(memfind(b, want));
                    if checked == Some(false) {
                        self.note_error(|| "response body missing expected fixture marker".into());
                        Err("body".into())
                    } else {
                        Ok(x)
                    }
                } else {
                    Ok(x)
                }
            }
        };
        let full = matches!(&verdict, Err(what) if what == crate::capacity::ERROR);
        if verdict.is_ok() && done >= ms && done < self.plan.end() {
            let window = (done - ms).as_secs() as usize;
            if let Some(slot) = local.completed_windows.get_mut(window) {
                *slot += 1;
            }
        }
        if !in_window && !full {
            return healthy;
        }
        if let Some(hit) = checked {
            local.body_total += 1;
            local.body_miss += u64::from(!hit);
        }
        match verdict {
            Ok(x) => {
                local.ok += 1;
                let _ = local
                    .latency
                    .record((done - started).as_nanos().max(1) as u64);
                if let Some(fb) = x.first_byte {
                    let _ = local
                        .first_byte
                        .record((fb.saturating_duration_since(started)).as_nanos().max(1) as u64);
                }
                let w = (started - ms).as_secs() as usize;
                if let Some(slot) = local.windows.get_mut(w.min(self.windows - 1)) {
                    *slot += 1;
                }
            }
            Err(what) => local.error(what),
        }
        healthy
    }

    fn note_error(&self, f: impl FnOnce() -> String) {
        if self.first_error.get().is_none() {
            let _ = self.first_error.set(f()); // a lost race just drops a String
        }
    }
}

/// Whether a worker sends the request scheduled at `started` in a plan that ends at `end`: every
/// arrival scheduled before the end is sent, also when a worker only frees up after it (the
/// open-loop backlog), so a stalled gateway shows up as latency.
fn sends(started: Instant, end: Instant) -> bool {
    started < end
}

async fn worker(ctx: Arc<Ctx>, mut sender: Option<Sender>, group: usize) -> Local {
    let mut local = Local::new(ctx.windows);
    let end = ctx.plan.end();
    let n = ctx.reqs.len() as u64;
    let limit = ctx.plan.timeout;
    loop {
        // The scheduled start: now (closed loop) or the next arrival instant (open loop). The pacer
        // wakes every idle worker once the last arrival is out; the deadline is only a backstop.
        let started = if let Some(permits) = &ctx.permits {
            let acquire = tokio::time::timeout_at((end + limit).into(), permits.acquire()).await;
            match acquire {
                Ok(Ok(p)) => p.forget(),
                _ => break,
            }
            let k = ctx.arrivals.fetch_add(1, Ordering::Relaxed);
            ctx.plan.start + Duration::from_secs_f64(k as f64 / ctx.rate)
        } else {
            Instant::now()
        };
        if !sends(started, end) {
            break;
        }
        let seq = ctx.seq.fetch_add(1, Ordering::Relaxed);
        let p = &ctx.reqs[(seq % n) as usize];
        let collect = p.expect_contains.is_some();
        let closed = matches!(&sender, Some(Sender::H2(s)) if s.is_closed());
        if sender.is_none() || closed {
            let got = match ctx.plan.proto {
                Proto::H1 => connect(ctx.plan.addr, Proto::H1, limit).await,
                Proto::H2c => {
                    let mut slot = ctx.h2[group].lock().await;
                    if !matches!(&*slot, Some(Sender::H2(s)) if !s.is_closed()) {
                        *slot = connect(ctx.plan.addr, Proto::H2c, limit).await.ok();
                    }
                    slot.as_ref()
                        .and_then(Sender::clone_h2)
                        .ok_or_else(|| std::io::Error::other("h2 group connect"))
                }
            };
            match got {
                Ok(s) => sender = Some(s),
                Err(_) => {
                    ctx.note_error(|| "connect".into());
                    if started >= ctx.plan.measure_start() {
                        local.error("connect".into());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            }
        }
        let s = sender.as_mut().expect("connected above");
        let result = tokio::time::timeout(limit, exchange(s, p, collect)).await;
        let done = Instant::now();
        // A failed h2 stream (above all a timeout) leaves its connection usable, and a closed one
        // is redialled for its whole group above: only an h1 connection is dropped here.
        if !ctx.record(&mut local, started, done, result, p) && ctx.plan.proto == Proto::H1 {
            sender = None;
        }
    }
    local
}

/// Run `plan` to completion on the current tokio runtime. Returns the merged outcome and the
/// first error text seen (for diagnosis), if any.
pub async fn run(plan: Plan) -> (Outcome, Option<String>) {
    run_observed(plan, None).await
}

pub async fn run_observed(
    plan: Plan,
    failure_503: Option<crate::failure_drain::Signal>,
) -> (Outcome, Option<String>) {
    let windows = (plan.measure.as_secs_f64().ceil() as usize).max(1);
    let (workers, rate) = match plan.shape {
        Shape::Closed { concurrency } => (concurrency.max(1), 0.0),
        Shape::Open { rate, connections } => (connections.max(1), rate.max(0.001)),
    };
    // A request the driver cannot send as written fails the run: never a substitute target.
    let reqs = match prepare(&plan) {
        Ok(r) => r,
        Err(e) => {
            let mut out = Outcome::new(windows);
            out.errors.insert("bad path".into(), 1);
            out.measured = plan.measure;
            return (out, Some(e));
        }
    };
    let permits = matches!(plan.shape, Shape::Open { .. }).then(|| Arc::new(Semaphore::new(0)));
    let per_conn = plan.h2_inflight.max(1);
    let groups = match plan.proto {
        Proto::H1 => 0,
        Proto::H2c => workers.div_ceil(per_conn),
    };
    let ctx = Arc::new(Ctx {
        reqs,
        windows,
        permits: permits.clone(),
        arrivals: AtomicU64::new(0),
        rate,
        seq: AtomicU64::new(0),
        first_error: std::sync::OnceLock::new(),
        failure_503,
        status_samples: std::array::from_fn(|_| std::sync::OnceLock::new()),
        h2: (0..groups).map(|_| tokio::sync::Mutex::new(None)).collect(),
        plan,
    });

    // Connections first (outside the measured window), then wait for the start instant.
    let mut senders: Vec<Option<Sender>> = Vec::with_capacity(workers);
    let limit = ctx.plan.timeout;
    // A failed attempt is retried by its worker, but its reason is kept: when the attempts outlast the
    // plan, no worker sends anything and it is the only trace of why.
    let opened =
        |got: std::io::Result<Sender>| got.map_err(|_| ctx.note_error(|| "connect".into())).ok();
    for i in 0..workers {
        let s = match ctx.plan.proto {
            Proto::H1 => opened(connect(ctx.plan.addr, Proto::H1, limit).await),
            Proto::H2c => {
                let mut slot = ctx.h2[i / per_conn].lock().await;
                if i % per_conn == 0 {
                    *slot = opened(connect(ctx.plan.addr, Proto::H2c, limit).await);
                }
                slot.as_ref().and_then(Sender::clone_h2)
            }
        };
        senders.push(s);
    }
    tokio::time::sleep_until(ctx.plan.start.into()).await;

    let stop = Arc::new(AtomicBool::new(false));
    let pacer = permits.map(|sem| {
        let (start, end, stop) = (ctx.plan.start, ctx.plan.end(), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("hammer-pacer".into())
            .spawn(move || {
                pace(Arc::clone(&sem), start, end, rate, &stop);
                // One more permit per worker: each maps past the end, which ends that worker.
                sem.add_permits(workers);
            })
            .expect("spawn pacer")
    });

    let handles: Vec<_> = senders
        .into_iter()
        .enumerate()
        .map(|(i, s)| tokio::spawn(worker(Arc::clone(&ctx), s, i / per_conn)))
        .collect();
    let mut out = Outcome::new(windows);
    for h in handles {
        if let Some(msg) = out.merge_join(h.await) {
            ctx.note_error(|| msg);
        }
    }
    stop.store(true, Ordering::Relaxed);
    if let Some(p) = pacer {
        p.thread().unpark();
        if p.join().is_err() {
            *out.errors.entry("pacer panic".into()).or_insert(0) += 1;
            ctx.note_error(|| "pacer panic".into());
        }
    }
    out.measured = ctx.plan.measure;
    out.status_samples = ctx
        .status_samples
        .iter()
        .enumerate()
        .filter_map(|(status, sample)| sample.get().map(|text| (status as u16, text.clone())))
        .collect();
    let first = ctx.first_error.get().cloned();
    (out, first)
}

/// Release one permit per scheduled arrival: sleep while the next arrival is far, spin when it is
/// near (the OS sleep granularity would otherwise skew every latency by up to a millisecond). A
/// pacer that wakes late, even after `end`, still releases every arrival due before it.
fn pace(sem: Arc<Semaphore>, start: Instant, end: Instant, rate: f64, stop: &AtomicBool) {
    let mut issued: u64 = 0;
    loop {
        let now = Instant::now();
        let until = now.min(end);
        if until >= start {
            let due = ((until - start).as_secs_f64() * rate) as u64 + 1;
            if due > issued {
                sem.add_permits((due - issued) as usize);
                issued = due;
            }
        }
        if now >= end || stop.load(Ordering::Relaxed) {
            break;
        }
        let next = (start + Duration::from_secs_f64(issued as f64 / rate)).min(end);
        let gap = next.saturating_duration_since(Instant::now());
        if gap > Duration::from_micros(400) {
            std::thread::park_timeout(gap - Duration::from_micros(250));
        } else {
            std::hint::spin_loop();
        }
    }
}

/// Percentile of a nanosecond histogram, in microseconds.
pub fn pct_us(h: &Histogram<u64>, q: f64) -> f64 {
    if h.is_empty() {
        return 0.0;
    }
    h.value_at_quantile(q) as f64 / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn req(path: &str) -> Req {
        Req {
            method: Method::GET,
            path: path.into(),
            headers: Vec::new(),
            body: Bytes::new(),
            expect_status: 200,
            expect_contains: None,
            form_begin: None,
            weight: 1,
            sign: None,
        }
    }

    fn plan(addr: SocketAddr, proto: Proto, path: &str) -> Plan {
        Plan {
            addr,
            proto,
            reqs: vec![req(path)],
            shape: Shape::Closed { concurrency: 1 },
            start: Instant::now(),
            warmup: Duration::from_millis(10),
            measure: Duration::from_millis(100),
            timeout: Duration::from_secs(1),
            h2_inflight: 1,
        }
    }

    #[test]
    fn response_samples_only_emit_allowlisted_routes_and_error_kinds() {
        for (path, body, expected) in [
            (
                "/v1/items?token=private-token",
                r#"{"error":{"code":"bad_gateway","message":"private-customer"}}"#,
                "GET v1 -> status 502 (bad_gateway)",
            ),
            (
                "/private-customer?token=private-token",
                r#"{"error":{"reason":"private-customer","code":"private-token"}}"#,
                "GET other -> status 502 (unclassified)",
            ),
            (
                "/api/v1/admin/keys?token=private-token",
                r#"{"error":{"reason":"mutation_budget","message":"private-customer"}}"#,
                "GET admin_keys -> status 502 (mutation_budget)",
            ),
        ] {
            let p = plan(([127, 0, 0, 1], 9).into(), Proto::H1, path);
            let prepared = prepare(&p).unwrap();
            assert_eq!(
                response_sample(&prepared[0], 502, body.as_bytes()),
                expected
            );
        }
    }

    /// `plan` as 10 arrivals that are all sent and measured however slow the machine is. The connections
    /// are opened after `start` is fixed, so on a loaded runner a closed loop can find its whole 100 ms
    /// window gone before the first send; an open loop sends every arrival scheduled in the window, late or
    /// not. The timeout is only a backstop against a hang.
    fn ten_arrivals(addr: SocketAddr, connections: usize) -> Plan {
        let mut p = plan(addr, Proto::H1, "/");
        p.shape = Shape::Open {
            rate: 100.0,
            connections,
        };
        p.warmup = Duration::ZERO;
        p.timeout = Duration::from_secs(30);
        p
    }

    fn ctx(plan: Plan, reqs: Vec<Prepared>, windows: usize) -> Ctx {
        Ctx {
            plan,
            reqs,
            windows,
            permits: None,
            arrivals: AtomicU64::new(0),
            rate: 0.0,
            seq: AtomicU64::new(0),
            first_error: std::sync::OnceLock::new(),
            failure_503: None,
            status_samples: std::array::from_fn(|_| std::sync::OnceLock::new()),
            h2: Vec::new(),
        }
    }

    /// No coordinated omission: a request that STARTS inside the measured window is counted
    /// (with its full latency) even when it completes after the window closed.
    #[test]
    fn a_request_started_in_the_window_counts_when_it_completes_after_it() {
        let p = plan(([127, 0, 0, 1], 9).into(), Proto::H1, "/");
        let started = p.measure_start() + Duration::from_millis(50);
        let done = p.end() + Duration::from_millis(500);
        let ctx = ctx(
            p,
            vec![Prepared {
                method: Method::GET,
                uri: Uri::from_static("/"),
                headers: HeaderMap::new(),
                body: Bytes::new(),
                expect_status: 200,
                expect_contains: None,
                sign: None,
                begin: None,
            }],
            1,
        );
        let mut local = Local::new(ctx.windows);
        let x = Exchange {
            status: 200,
            first_byte: Some(done),
            body: None,
        };
        assert!(ctx.record(&mut local, started, done, Ok(Ok(x)), &ctx.reqs[0]));
        assert_eq!(
            local.ok, 1,
            "the late completion of an in-window start is counted"
        );
        assert_eq!(local.latency.len(), 1, "and its latency recorded");
    }

    /// The open-loop backlog: an arrival scheduled before the end is still sent (and measured
    /// from its scheduled start) when a worker only frees up after the end.
    #[test]
    fn an_arrival_scheduled_before_the_end_is_sent_after_the_end() {
        let started = Instant::now();
        let end = started + Duration::from_millis(1);
        std::thread::sleep(Duration::from_millis(5));
        assert!(sends(started, end), "the backlog is sent, not dropped");
        assert!(!sends(end, end), "an arrival at the end is not");
    }

    #[test]
    fn completion_windows_follow_body_completion_not_arrival_or_first_byte() {
        let mut p = plan(([127, 0, 0, 1], 9).into(), Proto::H1, "/");
        p.warmup = Duration::from_secs(1);
        p.measure = Duration::from_millis(2500);
        let ms = p.measure_start();
        let reqs = prepare(&p).unwrap();
        let c = ctx(p, reqs, 3);
        let mut local = Local::new(3);
        assert_eq!(local.completed_windows, [0, 0, 0]);
        for (started, done) in [
            (ms - Duration::from_millis(2), ms - Duration::from_millis(1)),
            (ms - Duration::from_millis(1), ms),
            (
                ms + Duration::from_millis(100),
                ms + Duration::from_millis(1100),
            ),
            (
                ms + Duration::from_millis(100),
                ms + Duration::from_millis(2499),
            ),
            (
                ms + Duration::from_millis(100),
                ms + Duration::from_millis(2500),
            ),
            (
                ms + Duration::from_millis(100),
                ms + Duration::from_millis(4500),
            ),
        ] {
            c.record(
                &mut local,
                started,
                done,
                Ok(Ok(Exchange {
                    status: 200,
                    first_byte: Some(started),
                    body: None,
                })),
                &c.reqs[0],
            );
        }
        assert_eq!(
            local.completed_windows,
            [1, 1, 1],
            "early and late completions are excluded, not clamped"
        );
        assert_eq!(
            local.windows,
            [4, 0, 0],
            "arrival windows retain late completed requests"
        );
        assert_eq!(
            local.ok, 4,
            "warmup arrivals remain outside original totals"
        );
        assert_eq!(local.latency.len(), 4);
    }

    #[test]
    fn failed_or_missing_body_completions_do_not_create_throughput() {
        let p = plan(([127, 0, 0, 1], 9).into(), Proto::H1, "/");
        let ms = p.measure_start();
        let mut reqs = prepare(&p).unwrap();
        reqs[0].expect_contains = Some(b"expected".to_vec());
        let c = ctx(p, reqs, 1);
        let mut local = Local::new(1);
        for status in [200, 503] {
            c.record(
                &mut local,
                ms,
                ms + Duration::from_millis(1),
                Ok(Ok(Exchange {
                    status,
                    first_byte: Some(ms),
                    body: Some(b"wrong".to_vec()),
                })),
                &c.reqs[0],
            );
        }
        assert_eq!(local.completed_windows, [0]);
        assert_eq!(local.ok, 0);
        let mut out = Outcome::new(1);
        out.merge(local);
        out.merge(Local::new(1)); // A worker with no completed exchanges contributes zero.
        assert_eq!(out.completed_windows, [0]);
    }

    #[test]
    fn worker_completion_windows_merge_independently_of_arrival_windows() {
        let mut out = Outcome::new(3);
        for (arrived, completed) in [([4, 0, 0], [0, 1, 2]), ([0, 5, 0], [1, 3, 0])] {
            let mut worker = Local::new(3);
            worker.windows = arrived.to_vec();
            worker.completed_windows = completed.to_vec();
            out.merge(worker);
        }
        assert_eq!(out.windows, [4, 5, 0]);
        assert_eq!(out.completed_windows, [1, 4, 2]);
    }

    /// A path that is not a URI path is refused with a diagnosis, never sent as `/` (and, over
    /// h2c, never without its authority).
    #[test]
    fn an_unparsable_path_is_refused_not_sent_as_the_root() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // A listener that never answers: whatever is sent to it only times out.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        for proto in [Proto::H1, Proto::H2c] {
            let (out, first) = rt.block_on(run(plan(addr, proto, "/v1/chat completions")));
            assert_eq!(out.ok, 0);
            assert!(
                first.as_deref().is_some_and(|e| e.contains("bad path")),
                "{proto:?}: {first:?}"
            );
        }
        drop(silent);
    }

    /// The text between `from` and `to` in `src`: the doc comment of the field named by `to`.
    fn doc_of<'a>(src: &'a str, from: &str, to: &str) -> &'a str {
        let end = src.find(to).expect("field present");
        let start = src[..end].rfind(from).expect("previous field present");
        &src[start..end]
    }

    #[test]
    fn audit_observer_runs_only_for_first_unexpected_503() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let observer = crate::failure_drain::Observer::start_with(move || {
            count.fetch_add(1, Ordering::SeqCst);
            Err("fixture_unavailable")
        });
        let plan = plan("127.0.0.1:1".parse().unwrap(), Proto::H1, "/");
        let mut reqs = prepare(&plan).expect("prepared");
        let mut context = ctx(plan, Vec::new(), 1);
        context.failure_503 = Some(observer.signal());
        let mut local = Local::new(1);
        let now = Instant::now();
        reqs[0].expect_status = 503;
        context.record(
            &mut local,
            now,
            now,
            Ok(Ok(Exchange {
                status: 503,
                first_byte: None,
                body: Some(Vec::new()),
            })),
            &reqs[0],
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "an expected 503 is not a failure"
        );
        reqs[0].expect_status = 200;
        for status in [200, 502, 503, 503] {
            context.record(
                &mut local,
                now,
                now,
                Ok(Ok(Exchange {
                    status,
                    first_byte: None,
                    body: Some(Vec::new()),
                })),
                &reqs[0],
            );
            if status != 503 {
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            }
        }
        drop(context);
        assert!(observer.finish(true).is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// A `contains:` marker is checked on every answer with the expected status, but a miss is
    /// counted as `body_miss` (and fails the case) only for a request started inside the
    /// measured window; warmup and later misses are only logged. The field docs must state
    /// exactly that scope.
    #[test]
    fn contains_miss_counts_only_in_window_and_docs_say_so() {
        let start = Instant::now();
        let plan = Plan {
            addr: "127.0.0.1:9".parse().unwrap(),
            proto: Proto::H1,
            reqs: Vec::new(),
            shape: Shape::Closed { concurrency: 1 },
            start,
            warmup: Duration::from_secs(5),
            measure: Duration::from_secs(5),
            timeout: Duration::from_secs(1),
            h2_inflight: 1,
        };
        let ctx = ctx(plan, Vec::new(), 5);
        let p = Prepared {
            method: Method::GET,
            uri: Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            expect_status: 200,
            expect_contains: Some(b"hammer-ok".to_vec()),
            sign: None,
            begin: None,
        };
        let miss =
            |status: u16| -> Result<Result<Exchange, hyper::Error>, tokio::time::error::Elapsed> {
                Ok(Ok(Exchange {
                    status,
                    first_byte: None,
                    body: Some(b"no".to_vec()),
                }))
            };
        let mut local = Local::new(ctx.windows);
        let s = Duration::from_secs;
        // Warmup miss: logged, not counted.
        ctx.record(&mut local, start + s(1), start + s(2), miss(200), &p);
        // Miss of a request started after the window: logged, not counted.
        ctx.record(&mut local, start + s(10), start + s(11), miss(200), &p);
        assert_eq!((local.body_total, local.body_miss), (0, 0));
        assert!(ctx.first_error.get().is_some(), "the miss is logged");
        // Wrong status in the window: a status error, the body is not checked.
        ctx.record(&mut local, start + s(6), start + s(7), miss(503), &p);
        assert_eq!((local.body_total, local.body_miss), (0, 0));
        // Expected status in the window: checked and counted.
        ctx.record(&mut local, start + s(6), start + s(7), miss(200), &p);
        assert_eq!((local.body_total, local.body_miss), (1, 1));

        // The docs state that scope, not "every body, any miss fails".
        for doc in [
            doc_of(
                include_str!("scenario.rs"),
                "pub expect: u16,",
                "pub contains: Option<String>",
            ),
            doc_of(
                include_str!("driver.rs"),
                "pub expect_status: u16,",
                "pub expect_contains: Option<Vec<u8>>",
            ),
        ] {
            assert!(
                doc.contains("measured window") && doc.contains("warmup"),
                "doc must say misses count only in the measured window: {doc}"
            );
            assert!(
                !doc.contains("EVERY"),
                "doc must not overstate the check: {doc}"
            );
        }
    }

    /// Error text for the first-error report must be built inside the lazy
    /// `note_error` closure, so an error storm does not allocate per response.
    #[test]
    fn note_error_text_built_lazily() {
        let c = ctx(
            plan(([127, 0, 0, 1], 9).into(), Proto::H1, "/"),
            Vec::new(),
            1,
        );
        let built = AtomicUsize::new(0);
        for _ in 0..100 {
            c.note_error(|| {
                built.fetch_add(1, Ordering::Relaxed);
                "io".into()
            });
        }
        assert_eq!(built.load(Ordering::Relaxed), 1);
        assert_eq!(c.first_error.get().map(String::as_str), Some("io"));
    }

    /// h2c keeps `ceil(workers / h2_inflight)` connections for the whole run: a stream that times
    /// out does not break its h2 connection, so no worker dials a private one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h2c_timeouts_keep_the_shared_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&accepts);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                                Bytes::from_static(b"ok"),
                            )))
                        });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let plan = Plan {
            addr,
            proto: Proto::H2c,
            reqs: vec![req("/")],
            shape: Shape::Closed { concurrency: 8 },
            start: Instant::now() + Duration::from_millis(100),
            warmup: Duration::ZERO,
            measure: Duration::from_secs(1),
            timeout: Duration::from_millis(50),
            h2_inflight: 4,
        };
        let (out, _) = run(plan).await;
        assert!(out.errors.get("timeout").copied().unwrap_or(0) > 0);
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_panicking_worker_is_counted_as_an_error_not_dropped() {
        let mut out = Outcome::new(1);
        let r = tokio::spawn(async {
            panic!("boom");
            #[allow(unreachable_code)]
            Local::new(1)
        })
        .await;
        assert!(out.merge_join(r).is_some());
        assert_eq!(out.errors.get("worker panic"), Some(&1));
    }

    #[test]
    fn a_begun_form_yields_its_cookie_and_state() {
        let cookies = vec![
            "other=1; Path=/".to_string(),
            "__Host-busbar_login=abc.def; Path=/; Secure; HttpOnly".to_string(),
        ];
        let page = br#"<form><input type="hidden" name="__state" value="st4te_-9"><input name="username"></form>"#;
        let f = parse_form(&cookies, page).unwrap();
        assert_eq!(f.cookie, "__Host-busbar_login=abc.def");
        assert_eq!(f.state, "st4te_-9");
        // No cookie, an empty cookie, no state, an empty state: each is a reason, not a login.
        assert!(parse_form(&cookies[..1], page)
            .unwrap_err()
            .contains("cookie"));
        let empty = vec!["__Host-busbar_login=; Path=/".to_string()];
        assert!(parse_form(&empty, page).unwrap_err().contains("cookie"));
        assert!(parse_form(&cookies, b"<form></form>")
            .unwrap_err()
            .contains("__state"));
        let blank = br#"<input name="__state" value="">"#;
        assert!(parse_form(&cookies, blank).unwrap_err().contains("__state"));
    }

    #[test]
    fn the_state_placeholder_is_replaced_in_a_text_body_only() {
        let body = Bytes::from_static(b"__state={STATE}&username=a&password=b");
        assert_eq!(
            with_state(&body, "xyz"),
            Bytes::from_static(b"__state=xyz&username=a&password=b")
        );
        let plain = Bytes::from_static(b"username=a");
        assert_eq!(with_state(&plain, "xyz"), plain);
        let binary = Bytes::from_static(&[0xff, 0xfe, b'{']);
        assert_eq!(with_state(&binary, "xyz"), binary);
    }

    /// Every send of a form request is one whole login: a begin (GET) whose single-use state and
    /// cookie the POST carries, on both protocols' request paths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_form_request_begins_a_fresh_form_for_every_send() {
        use std::collections::HashSet;
        use std::sync::Mutex;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issued = Arc::new(AtomicUsize::new(0));
        let used = Arc::new(Mutex::new(HashSet::<String>::new()));
        let (iss, usd) = (Arc::clone(&issued), Arc::clone(&used));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (iss, usd) = (Arc::clone(&iss), Arc::clone(&usd));
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let (iss, usd) = (Arc::clone(&iss), Arc::clone(&usd));
                            async move {
                                let reply = |status: u16, body: String| {
                                    let mut r = http::Response::new(Full::new(Bytes::from(body)));
                                    *r.status_mut() = http::StatusCode::from_u16(status).unwrap();
                                    r
                                };
                                if req.method() == Method::GET {
                                    assert_eq!(
                                        req.uri().path_and_query().unwrap(),
                                        "/auth/token?method=m"
                                    );
                                    let n = iss.fetch_add(1, Ordering::SeqCst);
                                    let mut r = reply(
                                        200,
                                        format!(
                                            r#"<input type="hidden" name="__state" value="s{n}">"#
                                        ),
                                    );
                                    r.headers_mut().insert(
                                        http::header::SET_COOKIE,
                                        HeaderValue::from_str(&format!(
                                            "__Host-busbar_login=c{n}; Path=/; Secure"
                                        ))
                                        .unwrap(),
                                    );
                                    return Ok::<_, std::convert::Infallible>(r);
                                }
                                let cookie = req
                                    .headers()
                                    .get(http::header::COOKIE)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let body = String::from_utf8(body.to_vec()).unwrap();
                                let state = body
                                    .strip_prefix("__state=")
                                    .and_then(|r| r.split('&').next())
                                    .unwrap_or("")
                                    .to_string();
                                let n = state.trim_start_matches('s');
                                let fresh = usd.lock().unwrap().insert(state.clone());
                                if fresh && cookie == format!("__Host-busbar_login=c{n}") {
                                    Ok(reply(200, "You're in".into()))
                                } else {
                                    Ok(reply(
                                        409,
                                        format!("replayed or mismatched: {state} {cookie}"),
                                    ))
                                }
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let mut login = req("/auth/token");
        login.method = Method::POST;
        login.body = Bytes::from_static(b"__state={STATE}&username=a&password=b");
        login.headers = vec![(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )];
        login.expect_contains = Some(b"You're in".to_vec());
        login.form_begin = Some("/auth/token?method=m".into());
        let mut p = ten_arrivals(addr, 4);
        p.reqs = vec![login];
        let (out, first) = run(p).await;
        assert!(out.errors.is_empty(), "{:?} {first:?}", out.errors);
        assert_eq!(out.ok, 10, "{first:?}");
        assert_eq!(out.body_miss, 0);
        let posts = used.lock().unwrap().len();
        assert!(
            posts >= out.ok as usize,
            "every send used a state of its own"
        );
        assert_eq!(issued.load(Ordering::SeqCst), posts, "one begin per send");
    }

    /// A form that does not begin is a counted failure with its reason, never a send of the
    /// placeholder.
    #[tokio::test]
    async fn a_form_that_does_not_begin_is_a_failure_with_its_reason() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        |req: Request<hyper::body::Incoming>| async move {
                            assert_eq!(
                                req.method(),
                                Method::GET,
                                "no POST is sent without a state"
                            );
                            Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                                Bytes::from_static(b"<p>no form here</p>"),
                            )))
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let mut login = req("/auth/token");
        login.method = Method::POST;
        login.body = Bytes::from_static(b"__state={STATE}");
        login.form_begin = Some("/auth/token?method=m".into());
        let mut p = ten_arrivals(addr, 1);
        p.reqs = vec![login];
        let (out, first) = run(p).await;
        assert_eq!(out.ok, 0);
        assert_eq!(
            out.errors.get("status 0"),
            Some(&10),
            "{:?} {first:?}",
            out.errors
        );
        assert_eq!(
            first.as_deref(),
            Some("POST other -> status 0 (login_form)")
        );
        assert_eq!(
            out.status_samples[&0],
            "POST other -> status 0 (login_form)"
        );
    }

    /// A target whose accept queue is full drops the SYN: the attempt ends at the plan timeout.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn fix1_a_connection_attempt_is_bounded_by_the_plan_timeout() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut held = Vec::new();
        let full = Duration::from_millis(300);
        while let Ok(Ok(s)) = tokio::time::timeout(full, TcpStream::connect(addr)).await {
            held.push(s);
        }
        let mut p = plan(addr, Proto::H1, "/");
        p.timeout = Duration::from_millis(100);
        p.measure = Duration::from_millis(500);
        let ran = tokio::time::timeout(Duration::from_secs(10), run(p)).await;
        let (out, first) = ran.expect("a connection attempt outlived the plan timeout");
        assert_eq!(out.ok, 0);
        assert!(first.is_some_and(|e| e.contains("connect")));
    }

    /// A connect failure belongs to the window its request was scheduled in, not to the one the
    /// failure was seen in.
    #[tokio::test]
    async fn fix1_a_connect_failure_of_a_warmup_arrival_is_not_a_measured_error() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let mut p = plan(addr, Proto::H1, "/");
        p.start = Instant::now() - Duration::from_secs(2);
        p.warmup = Duration::from_secs(1);
        p.measure = Duration::from_secs(2);
        p.timeout = Duration::from_millis(100);
        let reqs = prepare(&p).unwrap();
        let mut c = ctx(p, reqs, 2);
        // One arrival, scheduled at the start of the warmup.
        c.permits = Some(Arc::new(Semaphore::new(1)));
        c.rate = 1.0;
        let c = Arc::new(c);
        let local = worker(Arc::clone(&c), None, 0).await;
        assert!(c.first_error.get().is_some(), "the connect failed");
        assert!(local.errors.is_empty(), "{:?}", local.errors);
    }

    #[test]
    fn fix1_a_late_pacer_releases_every_arrival_due_before_the_end() {
        let sem = Arc::new(Semaphore::new(0));
        let (now, ms) = (Instant::now(), Duration::from_millis);
        let (start, end) = (now - ms(100), now - ms(1));
        pace(Arc::clone(&sem), start, end, 100.0, &AtomicBool::new(false));
        let released = sem.available_permits();
        assert!(released >= 10, "{released}");
    }

    /// An open-loop run whose pacer only starts after the end still sends every scheduled arrival.
    #[tokio::test]
    async fn fix1_a_late_open_loop_run_sends_every_arrival_scheduled_before_the_end() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
                            Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                                Bytes::from_static(b"ok"),
                            )))
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let mut p = ten_arrivals(addr, 2);
        p.start = Instant::now() - Duration::from_millis(300);
        let (out, first) = run(p).await;
        assert_eq!(out.ok, 10, "{:?} {first:?}", out.errors);
    }
}
