// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PER-REQUEST WORK-BUDGET GATE (REQUEST-PATH-BUDGET, decision 206; OWED-095 G:46, G:47).
//!
//! One keyed OpenAI chat request, buffered and streamed, through the real native data listener on
//! the shared native-listener fixture (`native_listener_fixture.rs`): the keys chain, the linked
//! LLM plane serving one model from a loopback far end, priced by a stated card with a flat fee,
//! the application Store and its money book, the node the listener installs the unit on and the
//! process pulse that retires it. Counts the work it does, not how long it takes, and fails when
//! any count is above `perf/work-budget.toml`. An item with no entry there is measured and printed
//! (`WORK-COUNT section=<s> <item>=<n>`), not enforced.
//!
//! Counted (`busbar_contract::work_count`): heap allocations (this test build's counting global
//! allocator, `crate::GLOBAL`), plugin crossings (at the loader boundary, `Work::Crossing`), store
//! round trips (`Work::StoreRoundTrip`, requests submitted to the store plugin and answered),
//! upstream TCP connects (`Work::UpstreamConnect`), clock reads (`Work::ClockRead`) and shared-lock takes (`Work::SharedLock`: process-wide locks
//! and the buffer queues' pops and pushes, which every core contends for). A request is counted from the moment it is sent until its unit
//! is retired from the node and its one audit record is sealed: its answer, its money and its
//! record are all part of its work. A request's count is the lowest of [`RUNS`] identical requests
//! after [`WARM`] warm-up requests, so lazy first-use work, and background work that lands in only
//! some of the runs, do not raise it.
//!
//! The counters are process-wide statics, so a count is this request's work only while no other
//! test shares the process: every fixture test runs alone in its own child process
//! (`native_listener_fixture::in_own_process`), and the loopback client and far end run in it too
//! (the same in every run, so they never move a count between changes that do not touch them).

use super::*;

use crate::native_listener_fixture::{
    the_rest_free, with_native_fixture_serving_keyed, NativeFixture, RateCard, SERVING_POOL,
};
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::work_count::{Tally, KIND_SLOTS};

const BUDGET: &str = include_str!("../../../../perf/work-budget.toml");

/// Requests answered before counting, to take first-use work out of the measurement.
const WARM: usize = 1;
/// Warm-up for the keep-alive sections: the connector parks idle upstream connections per worker
/// thread and the test runtime runs four, so a request on a thread that has not dialled yet connects
/// once; eight warm-up requests reach every thread.
const WARM_KEEP_ALIVE: usize = 8;
/// Requests counted; each count is the lowest of these.
const RUNS: usize = 3;
/// How long one counted unit may take to retire and seal (the process pulse ticks every
/// `busbar_kernel::host_records::FLUSH_INTERVAL`).
const SETTLE: Duration = Duration::from_secs(10);

/// The counted items, in the order they are reported, with their names in the budget file.
const ITEMS: [&str; 10] = [
    "allocations",
    "plugin_crossings",
    "store_round_trips",
    "connector_clock_reads",
    "shared_locks",
    "digest_calls",
    "digest_bytes",
    "digest_bytes_before_answer",
    "store_round_trips_before_answer",
    "upstream_connects",
];

/// One request's counts: all its work, and the digest bytes and store round trips done before its
/// response body arrived (the work the caller waits for).
#[derive(Clone, Copy)]
struct Counts {
    total: Tally,
    answered: Tally,
}

/// The per-kind crossing counts, reported as `crossings_<kind>`: the ABI's seven kinds in code
/// order, then the crossings whose plugin kind was not known.
fn kind_counts(work: Tally) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = KindCode::ALL
        .iter()
        .map(|kind| {
            (
                format!("crossings_{}", kind.word()),
                work.crossings_of[*kind as usize],
            )
        })
        .collect();
    out.push(("crossings_unknown".to_owned(), work.crossings_of[0]));
    out
}

/// The budget line `name = number` (a `crossings_<kind>` name) under `[section]`, if there is one.
fn kind_budget(section: &str, name: &str) -> Option<u64> {
    let mut current = "";
    for line in BUDGET.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(head) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = head.trim();
        } else if current == section {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == name {
                    return Some(value.trim().parse().unwrap_or_else(|_| {
                        panic!("perf/work-budget.toml: `{line}` is not a whole number")
                    }));
                }
            }
        }
    }
    None
}

/// The model the fixture's plane serves, keyed in the stated card.
const MODEL: &str = "fixture-model";
/// The flat fee the card states (cents per request): every counted unit is billed.
const PER_REQUEST_FEE: i64 = 1;
const INPUT: u64 = 11;
const OUTPUT: u64 = 7;

/// The two served ends the gate counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fixture {
    /// The whole loop, delivered, buffered.
    BufferedOk,
    /// The same loop answered as a server-sent event stream, its usage in the last event.
    StreamedOk,
}

impl Fixture {
    fn body(self) -> busbar_contract::json::Value {
        busbar_contract::json::json!({
            // A request names the fixture's pool, as callers address the gateway.
            "model": SERVING_POOL,
            "stream": self == Fixture::StreamedOk,
            "messages": [{"role": "user", "content": "hi"}],
        })
    }

    /// The far end's whole HTTP/1.1 reply.
    /// `keep_alive` leaves the connection open after the reply; otherwise the far end says
    /// `connection: close`.
    fn reply(self, keep_alive: bool) -> String {
        let (content_type, body) = match self {
            Fixture::BufferedOk => (
                "application/json",
                busbar_contract::json::json!({
                    "id": "chatcmpl-budget", "object": "chat.completion", "created": 0,
                    "model": MODEL,
                    "choices": [{"index": 0, "finish_reason": "stop",
                                 "message": {"role": "assistant", "content": "hello"}}],
                    "usage": {"prompt_tokens": INPUT, "completion_tokens": OUTPUT,
                              "total_tokens": INPUT + OUTPUT}
                })
                .to_string(),
            ),
            Fixture::StreamedOk => (
                "text/event-stream",
                [
                    busbar_contract::json::json!({"id": "chatcmpl-budget", "object": "chat.completion.chunk",
                                       "created": 0, "model": MODEL,
                                       "choices": [{"index": 0, "delta": {"role": "assistant",
                                                                          "content": "hello"}}]})
                    .to_string(),
                    busbar_contract::json::json!({"id": "chatcmpl-budget", "object": "chat.completion.chunk",
                                       "created": 0, "model": MODEL,
                                       "choices": [{"index": 0, "delta": {},
                                                    "finish_reason": "stop"}],
                                       "usage": {"prompt_tokens": INPUT,
                                                 "completion_tokens": OUTPUT,
                                                 "total_tokens": INPUT + OUTPUT}})
                    .to_string(),
                    "[DONE]".to_owned(),
                ]
                .iter()
                .map(|event| format!("data: {event}\n\n"))
                .collect(),
            ),
        };
        let connection = if keep_alive {
            ""
        } else {
            "connection: close\r\n"
        };
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
             {connection}\r\n{body}",
            body.len()
        )
    }
}

/// A loopback far end answering every request with `reply`; its URL and its task.
async fn far_end(reply: String) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback far end");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    let reply: Arc<str> = reply.into();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let reply = Arc::clone(&reply);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if conn.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let length = text
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                if conn.read_exact(&mut body).await.is_err() {
                    return;
                }
                let _ = conn.write_all(reply.as_bytes()).await;
            });
        }
    });
    (url, task)
}

/// A loopback far end that keeps the connection: HTTP/1.1 keep-alive, request after request on one
/// socket until the client closes it, each answered with `reply` (which carries no `connection:
/// close`). The sections that count connects use it, so a request that can reuse a live connection
/// is seen to.
async fn far_end_keep_alive(reply: String) -> (String, tokio::task::JoinHandle<()>) {
    let (url, task, _) = far_end_keep_alive_over(reply, None).await;
    (url, task)
}

/// [`far_end_keep_alive`], over TLS when `acceptor` is given (the url is then `https://`). Also
/// returns the `authorization` header of the latest request it served, so a test can see which
/// credential reached the upstream.
async fn far_end_keep_alive_over(
    reply: String,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    Arc<std::sync::Mutex<String>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback far end");
    let scheme = if acceptor.is_some() { "https" } else { "http" };
    let url = format!("{scheme}://{}", listener.local_addr().expect("its address"));
    let reply: Arc<str> = reply.into();
    let seen = Arc::new(std::sync::Mutex::new(String::new()));
    let latest = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                return;
            };
            let reply = Arc::clone(&reply);
            let seen = Arc::clone(&seen);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(conn) = acceptor.accept(conn).await {
                            keep_alive_loop(conn, reply, seen).await
                        }
                    }
                    None => keep_alive_loop(conn, reply, seen).await,
                }
            });
        }
    });
    (url, task, latest)
}

/// Answer requests on one connection until the client closes it.
async fn keep_alive_loop<S>(mut conn: S, reply: Arc<str>, seen: Arc<std::sync::Mutex<String>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if conn.read(&mut byte).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if let Some(auth) = text
            .lines()
            .find_map(|line| line.strip_prefix("authorization:"))
        {
            *seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = auth.trim().to_owned();
        }
        let mut body = vec![0u8; length];
        if conn.read_exact(&mut body).await.is_err() {
            return;
        }
        if conn.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// A far end serving TLS from a private CA the operator trusts: the CA's PEM, and the acceptor for
/// a leaf the CA signed for `127.0.0.1`. (A self-signed leaf is not a valid trust anchor: the
/// product wants the CA that issued the server certificate.)
fn https_identity() -> (String, tokio_rustls::TlsAcceptor) {
    use busbar_contract::crypto::testing::rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair,
    };
    let ca_key = KeyPair::generate().expect("a CA key");
    let mut ca_params = CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("a self-signed CA");
    let issuer = Issuer::from_params(&ca_params, ca_key);
    let leaf_key = KeyPair::generate().expect("a leaf key");
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("leaf parameters")
        .signed_by(&leaf_key, &issuer)
        .expect("a leaf signed by the CA");
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![leaf.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                leaf_key.serialize_der(),
            )),
        )
    })
    .expect("the https far end's certificate and key");
    (ca.pem(), tokio_rustls::TlsAcceptor::from(config))
}

fn item(counts: Counts, name: &str) -> u64 {
    let work = counts.total;
    match name {
        "allocations" => work.allocations,
        "plugin_crossings" => work.crossings,
        "store_round_trips" => work.store_round_trips,
        "connector_clock_reads" => work.clock_reads,
        "shared_locks" => work.shared_locks,
        "digest_calls" => work.digest_calls,
        "digest_bytes" => work.digest_bytes,
        "digest_bytes_before_answer" => counts.answered.digest_bytes,
        "store_round_trips_before_answer" => counts.answered.store_round_trips,
        "upstream_connects" => work.upstream_connects,
        other => unreachable!("not a counted item: {other}"),
    }
}

/// One section of the budget file: `name = number` lines under `[section]`. An item with no line
/// has no budget yet: it is measured and reported, not enforced.
fn budget(section: &str) -> [Option<u64>; ITEMS.len()] {
    let mut current = "";
    let mut out = [None; ITEMS.len()];
    for line in BUDGET.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            current = name.trim();
            continue;
        }
        if current != section {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("perf/work-budget.toml: `{line}` is not `name = number`"));
        let value: u64 = value
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("perf/work-budget.toml: `{line}` is not a whole number"));
        if key.trim().starts_with("crossings_") {
            // A per-kind line: read by `kind_budget`.
            continue;
        }
        let at = ITEMS
            .iter()
            .position(|name| *name == key.trim())
            .unwrap_or_else(|| {
                panic!("perf/work-budget.toml: unknown count `{key}` in [{section}]")
            });
        assert!(
            out[at].replace(value).is_none(),
            "perf/work-budget.toml: `{key}` named twice in [{section}]"
        );
    }
    out
}

/// The sealed audit records the money book holds, counted without copying them.
fn sealed_count(fixture: &NativeFixture) -> usize {
    fixture
        .book
        .durability
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .audit_records()
        .len()
}

/// One request on `key`, counted from its send until its unit is retired and its one record is
/// sealed.
async fn counted(
    fixture: &NativeFixture,
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    key: &str,
    shape: Fixture,
) -> Counts {
    let body = shape.body().to_string();
    let sealed_before = sealed_count(fixture);
    // Diagnosis of `store_round_trips_before_answer` (VERDICT 40744/40752: 1 where the budget is
    // 0): every store round trip counted before the answer is named, with where it came from.
    let _ = busbar_contract::work_count::watch_store_trips(true);
    let sent = std::time::Instant::now();
    let before = Tally::now();
    let response = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(key)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = response.status().as_u16();
    let answer = response.bytes().await;
    let answered = Tally::now().since(before);
    let answered_after = sent.elapsed();
    let before_answer = busbar_contract::work_count::watch_store_trips(false);
    if !before_answer.is_empty() || answered.store_round_trips != 0 {
        println!(
            "WORK-COUNT {shape:?} store trips before the answer: {} counted, answered after {answered_after:?}",
            answered.store_round_trips
        );
        for trip in &before_answer {
            println!("WORK-COUNT {shape:?} store trip before the answer: {trip}");
        }
    }
    let settled = tokio::time::timeout(SETTLE, async {
        while fixture.node.native_pending() != 0
            || fixture.node.terminal_pending() != 0
            || sealed_count(fixture) <= sealed_before
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    let work = Tally::now().since(before);
    let answer = answer.expect("the answer's body reads to its end");
    assert_eq!(
        status,
        200,
        "{shape:?} must be served to count its work: {}",
        String::from_utf8_lossy(&answer)
    );
    assert!(
        settled.is_ok(),
        "{shape:?}: the unit retires and seals its record: {} installed, {} in the terminal book, \
         {} records sealed since",
        fixture.node.native_pending(),
        fixture.node.terminal_pending(),
        sealed_count(fixture) - sealed_before
    );
    assert_eq!(
        sealed_count(fixture),
        sealed_before + 1,
        "{shape:?}: one request seals exactly one record"
    );
    one_walk_per_plane_answer(shape, work);
    Counts {
        total: work,
        answered,
    }
}

/// PERF-ANSWER-ONE-WALK: the host passes over each plane answer's records once (the envelope check, the plane
/// decode and the hand-over to core are one walk). A ratio, not a budget: it holds for every request, so it is
/// enforced on each counted one. A served request answers through its plane, so 0 plane answers is a counter that
/// is not reached.
fn one_walk_per_plane_answer(shape: Fixture, work: Tally) {
    println!(
        "WORK-COUNT {shape:?} plane_answers={} plane_answer_walks={}",
        work.plane_answers, work.plane_answer_walks
    );
    assert!(
        work.plane_answers > 0,
        "{shape:?}: no plane answer was counted for a served request; the plane adapter's \
         Work::PlaneAnswer tally is not reached"
    );
    assert!(
        work.plane_answer_walks <= work.plane_answers,
        "{shape:?}: {} passes over the records of {} plane answers; each plane answer is walked once",
        work.plane_answer_walks,
        work.plane_answers
    );
}

/// Lowest count of each kind over [`RUNS`] requests, after [`WARM`] warm-up requests.
async fn measure(
    fixture: &NativeFixture,
    shape: Fixture,
    warm: usize,
    rotation: Option<&Rotation<'_>>,
) -> Counts {
    busbar_contract::work_count::count_allocations_through(|| {
        let stats = crate::GLOBAL.stats();
        stats.allocations as u64 + stats.reallocations as u64
    });
    // The process-wide buffer queues are lock-free, but every pop and push is a CAS on a line all
    // cores share: each block taken from them or given back is one shared take. Their observer is
    // the queues' own instrument (production installs none); this process installs only this one.
    busbar_plugin_sdk::host_side::out_bufs::observe_bufs(|_| {
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
    });
    let key = fixture.mint("work-budget", &[SERVING_POOL]).await;
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
    let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
    let client = reqwest::Client::new();
    for _ in 0..warm {
        let _ = counted(fixture, &client, addr, &key, shape).await;
    }
    let mut low = Tally {
        allocations: u64::MAX,
        crossings: u64::MAX,
        crossings_of: [u64::MAX; KIND_SLOTS],
        store_round_trips: u64::MAX,
        clock_reads: u64::MAX,
        shared_locks: u64::MAX,
        digest_calls: u64::MAX,
        digest_bytes: u64::MAX,
        plane_answers: u64::MAX,
        plane_answer_walks: u64::MAX,
        upstream_connects: u64::MAX,
    };
    let mut low_answered = Tally {
        digest_bytes: u64::MAX,
        store_round_trips: u64::MAX,
        ..Tally::default()
    };
    for _ in 0..RUNS {
        let counts = counted(fixture, &client, addr, &key, shape).await;
        let work = counts.total;
        low_answered.digest_bytes = low_answered.digest_bytes.min(counts.answered.digest_bytes);
        low_answered.store_round_trips = low_answered
            .store_round_trips
            .min(counts.answered.store_round_trips);
        low.allocations = low.allocations.min(work.allocations);
        low.crossings = low.crossings.min(work.crossings);
        for (low, got) in low.crossings_of.iter_mut().zip(work.crossings_of) {
            *low = (*low).min(got);
        }
        low.store_round_trips = low.store_round_trips.min(work.store_round_trips);
        low.clock_reads = low.clock_reads.min(work.clock_reads);
        low.shared_locks = low.shared_locks.min(work.shared_locks);
        low.digest_calls = low.digest_calls.min(work.digest_calls);
        low.digest_bytes = low.digest_bytes.min(work.digest_bytes);
        low.upstream_connects = low.upstream_connects.min(work.upstream_connects);
    }
    if let Some(rotation) = rotation {
        rotated_key_keeps_connections(fixture, &client, addr, &key, shape, rotation).await;
    }
    shutdown_tx.send(()).expect("signal the listener to stop");
    tokio::time::timeout(Duration::from_secs(2), serving)
        .await
        .expect("the listener stops once shutdown fires")
        .expect("the listener task joins");
    Counts {
        total: low,
        answered: low_answered,
    }
}

fn gate(section: &str, shape: Fixture, counts: Counts) {
    let measured = counts.total;
    // A served request enters its plane: a crossing count of 0 is a loader boundary that counts
    // nothing, and a gate over it could never fail.
    assert!(
        measured.crossings > 0,
        "[{section}] {shape:?}: no plugin crossing was counted for a served request; the loader \
         boundary's Work::Crossing tally is not reached"
    );
    let budget = budget(section);
    let mut over = Vec::new();
    for (name, got) in kind_counts(measured) {
        println!("WORK-COUNT section={section} {name}={got}");
        if let Some(max) = kind_budget(section, &name) {
            if got > max {
                over.push(format!("{name} = {got} (budget {max})"));
            }
        }
    }
    for (name, max) in ITEMS.iter().zip(budget) {
        let got = item(counts, name);
        // Fixed, greppable: one line per item, read to write the first budget.
        println!("WORK-COUNT section={section} {name}={got}");
        match max {
            None => println!(
                "work-budget [{section}] {shape:?}: {name} has no budget yet; measured, not \
                 enforced (add `{name} = {got}` to perf/work-budget.toml)"
            ),
            Some(max) if got > max => over.push(format!("{name} = {got} (budget {max})")),
            Some(max) if got < max => println!(
                "work-budget [{section}] {shape:?}: {name} = {got} fell below its budget {max}; \
                 lower perf/work-budget.toml to it in this change (budgets only ratchet down)"
            ),
            Some(_) => {}
        }
    }
    assert!(
        over.is_empty(),
        "[{section}] {shape:?}: per-request work went UP; remove the work, never raise \
         perf/work-budget.toml: {over:?}"
    );
}

/// The card both requests are priced by: [`MODEL`] per token and a flat fee per request.
fn card() -> RateCard {
    RateCard {
        // A present card prices every class the plane declares: the rest explicitly free.
        lanes: busbar_contract::json::json!({ MODEL: { "units": the_rest_free(busbar_contract::json::json!({
            "input": 1, "output": 1, "cache_read": 0, "cache_write": 1
        })) } }),
        per_request_fee: PER_REQUEST_FEE,
    }
}

/// How the far end serves its sockets, and the warm-up that goes with it.
#[derive(Clone, Copy)]
enum FarEnd {
    /// One request per socket, then `connection: close`: every request must connect, so
    /// `upstream_connects` is 1 and the warm-up of one is enough ([`WARM`]).
    CloseEach,
    /// HTTP/1.1 keep-alive: a live connection can be reused, and the warm-up reaches every worker
    /// thread's connector shard ([`WARM_KEEP_ALIVE`]).
    KeepAlive,
}

async fn run(
    section: &'static str,
    shape: Fixture,
    far: FarEnd,
    upstream_key: Option<&'static str>,
) {
    let (url, far_end_task, warm) = match far {
        FarEnd::CloseEach => {
            let (url, task) = far_end(shape.reply(false)).await;
            (url, task, WARM)
        }
        FarEnd::KeepAlive => {
            let (url, task) = far_end_keep_alive(shape.reply(true)).await;
            (url, task, WARM_KEEP_ALIVE)
        }
    };
    with_native_fixture_serving_keyed(card(), MODEL, &url, upstream_key, |fixture| async move {
        let measured = measure(&fixture, shape, warm, None).await;
        gate(section, shape, measured);
    })
    .await;
    far_end_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_buffered_openai_request_stays_within_its_work_budget() {
    run("buffered", Fixture::BufferedOk, FarEnd::CloseEach, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streamed_openai_request_stays_within_its_work_budget() {
    run("streamed", Fixture::StreamedOk, FarEnd::CloseEach, None).await;
}

/// The same buffered request to a keyless plaintext upstream that keeps its connections alive: a
/// live connection is reused, so a request dials none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_buffered_openai_request_to_a_keep_alive_upstream_stays_within_its_work_budget() {
    run("reuse", Fixture::BufferedOk, FarEnd::KeepAlive, None).await;
}

/// The same with an api key on the upstream, over plaintext: the connector gives a credential in
/// clear no reuse key, so every request dials its own connection (NET-REUSE ratchets this to 0).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_buffered_openai_request_with_an_upstream_key_to_a_keep_alive_upstream_stays_within_its_work_budget(
) {
    run(
        "reuse_key",
        Fixture::BufferedOk,
        FarEnd::KeepAlive,
        Some("sk-work-budget"),
    )
    .await;
}

/// FLAKE-WORKBUDGET: the process pulse's store upkeep (`Node::settle_store`: the in-doubt settle and
/// the receipt-generation pass, which scans the owner rows and the overlay staging markers) runs on
/// the same runtime as the request, on its own 1 s tick. When a tick's pass overlapped a request's
/// window its scans were counted as the request's, so `store_round_trips_before_answer` read 1
/// against its budget of 0 in only some runs (loops 40787, 40805). Here that pass runs back to back
/// for the whole measurement, so every counted request overlaps it: the request's store items still
/// hold their budget, because upkeep is not the request's work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_upkeep_beside_a_request_is_not_counted_as_its_work() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let shape = Fixture::BufferedOk;
    let (url, far_end_task) = far_end(shape.reply(false)).await;
    with_native_fixture_serving_keyed(card(), MODEL, &url, None, |fixture| async move {
        let stop = Arc::new(AtomicBool::new(false));
        let passes = Arc::new(AtomicU64::new(0));
        let upkeep = {
            let (node, stop, passes) = (
                Arc::clone(&fixture.node),
                Arc::clone(&stop),
                Arc::clone(&passes),
            );
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    node.settle_store().await;
                    passes.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            })
        };
        let measured = measure(&fixture, shape, WARM, None).await;
        stop.store(true, Ordering::Relaxed);
        upkeep.await.expect("the upkeep loop joins");
        let passes = passes.load(Ordering::Relaxed);
        println!("WORK-COUNT section=upkeep settle_passes={passes}");
        assert!(
            passes > RUNS as u64,
            "the store upkeep ran {passes} passes beside {RUNS} counted requests; it must overlap each"
        );
        let budget = budget("buffered");
        let mut over = Vec::new();
        for name in ["store_round_trips", "store_round_trips_before_answer"] {
            let at = ITEMS
                .iter()
                .position(|item| *item == name)
                .expect("a counted item");
            let max = budget[at]
                .unwrap_or_else(|| panic!("perf/work-budget.toml: [buffered] has no `{name}`"));
            let got = item(measured, name);
            println!("WORK-COUNT section=upkeep {name}={got}");
            if got > max {
                over.push(format!("{name} = {got} (budget {max})"));
            }
        }
        assert!(
            over.is_empty(),
            "[upkeep] {shape:?}: the store upkeep beside the request was counted as its work: \
             {over:?}"
        );
    })
    .await;
    far_end_task.abort();
}

/// How the upstream api key is rotated mid-test, as an operator does: its `{ file: }` secret is
/// rewritten, and the product re-reads it on its own poll (every 30 seconds, no reload).
struct Rotation<'a> {
    /// The secret file the provider's `api_key` names.
    file: &'a std::path::Path,
    /// The key the file is rewritten to.
    new_key: &'static str,
    /// The `authorization` header of the latest request the far end served.
    seen: &'a std::sync::Mutex<String>,
}

/// How long the product may take to pick up a rotated key (its poll is 30 seconds).
const ROTATION_PICKUP: Duration = Duration::from_secs(150);

/// After the counted runs: rotate the upstream key, send requests until the far end sees the new
/// key (so the rotation is proved to have reached the wire), then count three more requests. A
/// rotation must not cost a new connection: none of the three dials.
async fn rotated_key_keeps_connections(
    fixture: &NativeFixture,
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    key: &str,
    shape: Fixture,
    rotation: &Rotation<'_>,
) {
    let seen = || {
        rotation
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    println!(
        "WORK-COUNT reuse_https before rotation the far end saw {:?}",
        seen()
    );
    std::fs::write(rotation.file, rotation.new_key).expect("rotate the upstream key's file");
    let wanted = format!("bearer {}", rotation.new_key);
    let began = std::time::Instant::now();
    while seen() != wanted {
        assert!(
            began.elapsed() < ROTATION_PICKUP,
            "the rotated upstream key never reached the far end within {ROTATION_PICKUP:?}: it saw {:?}",
            seen()
        );
        let _ = counted(fixture, client, addr, key, shape).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!(
        "WORK-COUNT reuse_https rotated key reached the far end after {:?}",
        began.elapsed()
    );
    let mut connects = Vec::new();
    for _ in 0..RUNS {
        let counts = counted(fixture, client, addr, key, shape).await;
        connects.push(counts.total.upstream_connects);
    }
    println!("WORK-COUNT reuse_https after_rotation upstream_connects={connects:?}");
    assert!(
        connects.iter().all(|dials| *dials == 0),
        "after the upstream key was rotated, requests dialled {connects:?} new connections; a \
         rotation must reuse the live connections (0 each)"
    );
}

/// The https production shape: the upstream is TLS from a private CA the operator trusts
/// (`outbound.tls`), with no `insecure_transport`, and carries an api key from a file. Live
/// connections are reused, and stay reused when the key is rotated.
async fn run_https(section: &'static str, shape: Fixture) {
    let (ca_pem, acceptor) = https_identity();
    let (url, far_end_task, seen) =
        far_end_keep_alive_over(shape.reply(true), Some(acceptor)).await;
    crate::native_listener_fixture::with_native_fixture_serving_https(
        card(),
        MODEL,
        &url,
        &ca_pem,
        "sk-work-budget-1",
        |fixture, key_file| async move {
            let rotation = Rotation {
                file: &key_file,
                new_key: "sk-work-budget-2",
                seen: &seen,
            };
            let measured = measure(&fixture, shape, WARM_KEEP_ALIVE, Some(&rotation)).await;
            gate(section, shape, measured);
        },
    )
    .await;
    far_end_task.abort();
}

/// The same buffered request to an https upstream (a private CA the operator trusts) carrying an
/// api key: a live connection is reused, and stays reused after the key is rotated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_buffered_openai_request_to_a_keep_alive_https_upstream_stays_within_its_work_budget() {
    run_https("reuse_https", Fixture::BufferedOk).await;
}

/// The store clock reads of each plugin-records operation, against `[records]` in
/// perf/work-budget.toml (RECORDS-CLOCK, designer binding 3): a lookup and a refused claim judge on
/// the clock their own read answered and read none of their own; a winning claim reads one, for
/// its stamp (relative TTL) or its late check (deferred window). Counted on the kernel's in-memory
/// test store, whose `clock()` counts its calls; the store's clock answers ride every read.
#[tokio::test]
async fn plugin_records_operations_stay_within_their_clock_read_budget() {
    use busbar_kernel::persistence::test_backend::{attach, Backend};
    use busbar_kernel::plugin_records::{PluginRecords, Scope, StoreRecords};
    use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
    use std::sync::atomic::Ordering;

    const STORE_S: u64 = 1_000_000_000;
    let backend = std::sync::Arc::new(Backend::default());
    backend.now.store(STORE_S, Ordering::SeqCst);
    let node = StoreRecords::new(std::sync::Arc::new(
        attach(std::sync::Arc::clone(&backend)).await,
    ));
    let who = Caller {
        plugin: "auth-webhook-signature",
        kind: busbar_plugin_sdk::types::KindCode::Plane,
        name: "hooks",
        instance: 7,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now(),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    };
    let s = Scope::default();
    node.put(&who, s, b"ix/1", b"v", 30).await.expect("put");
    let reads = || backend.clock_reads.swap(0, Ordering::SeqCst);
    reads();

    let mut counts = Vec::new();
    let found = node
        .get(&who, s, b"ix/1", &mut |_: &[u8]| {})
        .await
        .expect("get");
    assert!(found);
    let missing = node
        .get(&who, s, b"ix/none", &mut |_: &[u8]| {})
        .await
        .expect("get");
    assert!(!missing);
    counts.push(("lookup_clock_reads", reads() / 2));
    assert!(node.claim(&who, s, b"r/1", b"1", 30).await.expect("claim"));
    counts.push(("winning_claim_clock_reads", reads()));
    assert!(!node.claim(&who, s, b"r/1", b"1", 30).await.expect("claim"));
    counts.push(("refused_claim_clock_reads", reads()));
    assert!(node
        .claim_until(&who, s, b"j/1", b"1", STORE_S + 60)
        .await
        .expect("claim_until"));
    counts.push(("winning_claim_until_clock_reads", reads()));
    assert!(!node
        .claim_until(&who, s, b"j/1", b"1", STORE_S + 60)
        .await
        .expect("claim_until"));
    counts.push(("refused_claim_until_clock_reads", reads()));

    let mut over = Vec::new();
    for (name, got) in counts {
        println!("WORK-COUNT section=records {name}={got}");
        let max = kind_budget("records", name)
            .unwrap_or_else(|| panic!("perf/work-budget.toml: [records] has no `{name}` line"));
        if got > max {
            over.push(format!("{name} = {got} (budget {max})"));
        } else if got < max {
            println!(
                "work-budget [records]: {name} = {got} fell below its budget {max}; lower \
                 perf/work-budget.toml to it in this change (budgets only ratchet down)"
            );
        }
    }
    assert!(
        over.is_empty(),
        "[records]: a plugin-records operation reads the store clock more often; remove the read, \
         never raise perf/work-budget.toml: {over:?}"
    );
}

/// [run_create] (RUN-ONCE B, IX-J): a run's CREATE makes NO store call on its request, by the work
/// counter. On the fixture's real application Store (the native store plugin, whose adapter counts
/// `Work::StoreRoundTrip`), the WHOLE create path is counted (IX-J REVIEW 15:53 CHANGE 7): the run
/// opened, its binding held for the money candidate, and the paid forward through
/// `RunOpening::dispatch_after` once the node's money tick (MW's real writer on this Store, the run
/// work lane beside it) recorded the run. The tick's store work is counted apart, to prove the
/// counter sees this Store (the tick does store work; the request does none). LIMIT: the
/// DurableDecider WORK_OPEN arm composes these pieces as `StoreWork::open_billed_run` (RUN-ONCE-WIRE);
/// this entry still composes them by hand (`open_run` + the book's `bind`), not through that arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_create_makes_no_store_call_on_its_request() {
    use crate::native_listener_fixture::{with_native_fixture, Deployment};
    use busbar_kernel::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter};
    use busbar_kernel::governance::batch::run_riders;
    use busbar_kernel::governance::batch::run_tail::{RunBinding, RunBook, RunId};
    use busbar_kernel::host_work::RecoveryBinding;
    use busbar_kernel::plane_driver::port_work::StoreWork;
    use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
    use busbar_plugin_sdk::records::{tag, Reply, Writer};
    use std::sync::Arc;

    const SECTION: &str = "run_create";
    // The bare deployment configures no model, so its card prices no lane (a rate entry names a
    // model defined under `pools.models`); the run create measured here bills nothing.
    let deployment = Deployment::bare(RateCard::unpriced());
    with_native_fixture(deployment, |fixture| async move {
        let store = fixture
            .app
            .load()
            .governance
            .as_ref()
            .expect("the fixture's App governs")
            .core_store_handle()
            .expect("the application Store");
        let work = Arc::new(StoreWork::new(
            Arc::clone(&store),
            Arc::new(
                |subject: &str, _now_s: u64| -> Result<RecoveryBinding, &'static str> {
                    Ok(RecoveryBinding {
                        principal: subject.to_owned(),
                        generation: "g1".into(),
                        created_at: 7,
                        expires_at: None,
                    })
                },
            ),
            Arc::new(|| 1_000_000),
        ));
        work.set_recovery_ready(true);
        let who = Caller {
            plugin: "plane-widgets",
            kind: busbar_plugin_sdk::types::KindCode::Plane,
            name: "widgets",
            instance: 7,
            slot: 0,
            chain: 1,
            deadline: std::time::Instant::now() + Duration::from_secs(5),
            stack: CallStack::default(),
            out_of_process: false,
            mono_ns: 0,
            limits: InstanceLimits::default(),
        };
        let mut identity = Reply::new();
        identity
            .put_text(tag::ID_SUBJECT, "alice")
            .expect("a subject identity");
        let mut book = RunBook::new();
        let binding = RunBinding::new(vec!["group:widgets@day".into()], "widgets/runs", "alice")
            .expect("a binding");

        // The node's money tick, as the switch runs it: MW's real writer on this same Store and the
        // run work lane beside it (IX-J REVIEW 15:53 CHANGE 5).
        let latch = MoneyLatch::new(1_000_000, tokio::time::Instant::now());
        let mut money = MoneyWriter::open(Arc::clone(&store), 9_300, latch)
            .await
            .expect("a fresh node opens its money writer");
        let lane = run_riders::RunWorkLane::new(Arc::clone(&work));

        // THE CREATE, end to end as the WORK_OPEN arm composes it (IX-J REVIEW 15:53 CHANGE 7): the
        // run opened, its binding held for the money candidate, then (once the tick recorded
        // it) the paid FORWARD through `dispatch_after`. Every piece of the request is counted;
        // the tick between them is counted apart.
        // Every store round trip counted in the request's windows is named, with where it came from.
        let _ = busbar_contract::work_count::watch_store_trips(true);
        let before = Tally::now();
        let opening = work
            .open_run(&who, identity.as_bytes(), "/runs/1", 60)
            .expect("a run opens on the request");
        let reference = opening.run();
        book.bind(RunId::new("widgets", reference).expect("a run id"), binding);
        let mut create = Tally::now().since(before);
        let mut trips = busbar_contract::work_count::watch_store_trips(false);

        let before = Tally::now();
        run_riders::ride(&mut book, &mut money);
        let outcome = money.tick(Vec::new()).await;
        run_riders::ended(&mut book, &outcome, None);
        run_riders::after_commit(&mut book, &lane).await;
        let flush = lane.run().await;
        let tick = Tally::now().since(before);
        assert_eq!(
            flush.written, 1,
            "[{SECTION}]: the tick wrote the run's row after its binding committed: {outcome:?}"
        );

        let forwarded = std::sync::atomic::AtomicUsize::new(0);
        let _ = busbar_contract::work_count::watch_store_trips(true);
        let before = Tally::now();
        let sent = opening
            .dispatch_after(std::time::Instant::now() + Duration::from_secs(5), |text| {
                let forwarded = &forwarded;
                async move {
                    forwarded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    text
                }
            })
            .await
            .expect("the run is recorded: the paid forward goes");
        let dispatch = Tally::now().since(before);
        trips.extend(busbar_contract::work_count::watch_store_trips(false));
        create.store_round_trips += dispatch.store_round_trips;
        assert_eq!(
            forwarded.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "[{SECTION}]: the paid forward ran once"
        );
        assert_eq!(
            busbar_kernel::host_work::parse_reference(sent.as_bytes()),
            Some(reference),
            "[{SECTION}]: the forward carries the run's reference"
        );

        println!(
            "WORK-COUNT section={SECTION} store_round_trips={}",
            create.store_round_trips
        );
        println!(
            "WORK-COUNT section={SECTION} tick_store_round_trips={}",
            tick.store_round_trips
        );
        let max = kind_budget(SECTION, "store_round_trips").unwrap_or_else(|| {
            panic!("perf/work-budget.toml: [{SECTION}] has no `store_round_trips` line")
        });
        assert!(
            create.store_round_trips <= max,
            "[{SECTION}]: a run create made {} store calls on its request (budget {max}); the \
             request never touches a store, the tick does: {trips:#?}",
            create.store_round_trips
        );
        assert!(
            tick.store_round_trips > 0,
            "[{SECTION}]: the counter sees this Store (the tick's run row work counted none)"
        );
    })
    .await;
}

/// WBAUDIT c2 (n47, lanes 41064 + 41038): [run_create] counted one request trip, a Read of
/// `busbar.scan.v1` (the PRICES scan-generation guard, `Prices::unchanged_since`) on a store lane
/// thread with no host frames. It is the price history's background maintenance pass
/// (`PriceTableStore::maintain`, every `RESCAN_INTERVAL` on the shared runtime): whether its tick
/// lands inside a request's counted window is timing alone (0 on 41023, 1 after the tokio 1.54
/// bump). Here the pass runs INSIDE a counted window, every time, so the interleaving is forced:
/// its store work is the node's upkeep and never the request's.
/// Dev pipeline 60325: the audit notary's stamp commit (`commit slot 0`, driven alone on a fresh
/// task while no request confirm carried it) landed in this window; the notary is upkeep too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn price_maintenance_beside_a_request_is_not_counted_as_its_work() {
    use crate::native_listener_fixture::{with_native_fixture, Deployment};

    let deployment = Deployment::bare(RateCard::unpriced());
    with_native_fixture(deployment, |_fixture| async move {
        let book = Arc::clone(
            crate::root::kernel::ROOT_RATE_CARD
                .rate_card_store()
                .expect("the fixture's boot bound and loaded the rate-card Store"),
        );
        let _ = busbar_contract::work_count::watch_store_trips(true);
        let upkept = busbar_contract::work_count::upkeep_work();
        let before = Tally::now();
        // As `start_background` runs it: its own task on the shared runtime, beside the request.
        tokio::spawn(async move { book.maintain().await })
            .await
            .expect("the maintenance pass joins");
        let window = Tally::now().since(before);
        let upkept = busbar_contract::work_count::upkeep_work().wrapping_sub(upkept);
        let trips = busbar_contract::work_count::watch_store_trips(false);
        println!(
            "WORK-COUNT section=price_upkeep store_round_trips={} upkeep_work={upkept}",
            window.store_round_trips
        );
        assert_eq!(
            window.store_round_trips, 0,
            "the price maintenance pass beside a request was counted as its work: {trips:#?}"
        );
        assert!(
            upkept > 0,
            "the price maintenance pass did store work (its generation probe or rescan), counted \
             as upkeep"
        );
    })
    .await;
}
