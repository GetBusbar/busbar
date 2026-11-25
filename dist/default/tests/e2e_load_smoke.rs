// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PROD-READINESS LOAD SMOKE: the shipped binary stays up under a minute of ordinary sustained load,
//! and gives back the memory that load used.
//!
//! This is an availability and correctness test, not a performance cap: it is in the gating set
//! (never in `ci/perf-cap-tests.txt`, never in `ci/known-failures.txt`). It bounds no throughput and
//! no latency. It fails only when the node refuses or drops calls under light load, when its memory
//! grows without bound, or when its audit trail falls behind.
//!
//! Why it exists (PT2 baseline, `pm/PT2-BASELINE.md`, 2026-11-23): the 1.6.0 default distribution,
//! booted on its own first-boot migration of the 1.5.5 benchmark config, answered
//! `503 {"error":{"code":"unavailable","message":"The gateway is at capacity..."}}`
//! (`Refusal::GatewayFull`) after about 15 s of sustained load even at concurrency 1. Its resident
//! memory grew 20-45 MiB/s to 1,352 MiB (peak 1,491 MiB) at c=32 and was still 1,240 MiB after load,
//! still growing 10 s after load stopped (647 to 749 MiB in the c=1 diagnosis), and it logged
//! `audit lines have gone unstamped for too long diag=BUSBAR-2050` under that same light load.
//! 1.5.5 held 21.04 MiB flat. The perf-cap tests missed it: each is short, bursty, in-process, or
//! measures something else (idle connections, one burst of streams, live heap after a settle wait),
//! and none of them gates.
//!
//! The real binary, a priced model behind a kept-alive scripted OpenAI upstream on loopback, one
//! minted key, [`CLIENTS`] kept-alive clients (each its own connection):
//!
//! 1. [`WARM`] calls warm the node (perf-bar warms with 200), then the node rests [`REST`] and its
//!    resident memory (`VmRSS` of `/proc/<pid>/status`) is read: the warm reading.
//! 2. For the load window (60 s; `BUSBAR_LOOP_WINDOW_S` shortens it in the dev loop) the clients call `POST /v1/chat/completions` back to back, every
//!    [`STREAM_EVERY`]th call streamed (`stream: true`, usage included). Every answer is `200`
//!    (zero 5xx, zero other refusals), every streamed answer reaches `data: [DONE]`, and no client
//!    sees a connection error (refused connect, reset, early close, read timeout of [`READ_TIMEOUT`]).
//! 3. The node's resident memory at the end of load exceeds the warm reading by less than
//!    [`LOAD_GROWTH_BOUND`].
//! 4. [`AFTER`] after load, its resident memory is not above the end-of-load reading (plus
//!    [`AFTER_SLACK`] of reading noise): what load used is given back or held flat, never still growing.
//! 5. The node's log has no BUSBAR-2050 (audit lines unstamped for too long) and no BUSBAR-2049
//!    (an audit stamp failed): every audit line of the run was stamped.
//!
//! Total wall about 95 s (boot, warm, 60 s load, 30 s watch).

#![cfg(target_os = "linux")]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;
// DIAGNOSTIC (LOADSMOKE-DIAG): remove in the round that fixes the cause of the memory growth.
mod load_smoke_heap;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, Value};
use e2e_support::{bearer, chat_answer, dechunk, Deployment};

/// Kept-alive clients calling at once (the brief's c=8; the perf-bar CPU-per-request cell's c=8).
const CLIENTS: usize = 8;
/// Every this-many-th call of a client is a streamed call (a quarter of the load streams).
const STREAM_EVERY: usize = 4;
/// Calls that warm the node before the warm reading (perf-bar warms with 200).
const WARM: usize = 200;
/// The rest before the warm reading: past the housekeeping tick's longest period
/// (`advanced.usage_flush_interval_ms` is clamped to 1,000 ms), as `e2e_idle_connection_memory`.
const REST: Duration = Duration::from_secs(2);
/// How long after load the node's memory is read again.
const AFTER: Duration = Duration::from_secs(30);
/// How long a client waits for any part of an answer before it counts a connection error. The
/// node answers a loopback scripted upstream in well under a millisecond (1.5.5: 51 us added p50);
/// a call this late is a stalled node.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 1.5.5's measured resident memory, cold idle (PT2 baseline A1, openai>openai, "RSS idle, cold":
/// 7.42 MiB), in KiB.
const V155_IDLE_KIB: u64 = 7_598;
/// 1.5.5's measured resident memory under sustained load (PT2 baseline A1, openai>openai, "RSS
/// under load, c=32 steady": 21.04 MiB, 300 s at c=32), in KiB. The README's 1.5.1 figure agrees
/// (7.3 MiB idle, 22.4 MiB under sustained load).
const V155_UNDER_LOAD_KIB: u64 = 21_545;
/// The headroom over what 1.5.5's load added. Four times, because: this gating job runs the debug
/// build (unoptimised frames and buffers; `e2e_idle_connection_memory` margins its v1.5.5 figure
/// for the same reason) where 1.5.5's figure is the release build; 1.6.0's default composition
/// fills bounded structures 1.5.5 did not have (the 1,024-record audit ring, notary, journal) and
/// keeps an allocator arena per data worker; and the runner is shared. It is still 25 times under
/// the 1,352 MiB 1.6.0 reached, so a backlog that grows with every call cannot pass.
const HEADROOM: u64 = 4;
/// What sustained load may add to the node's resident memory over its warm reading: 1.5.5's
/// growth from idle to under load (21.04 - 7.42 = 13.62 MiB) times [`HEADROOM`], about 54.5 MiB.
/// A growth bound, not an absolute one: the node's idle footprint (binary size, startup state) is
/// a separate, measured gap of its own (PT2 baseline gaps 4 and 5) and not what this test judges.
const LOAD_GROWTH_BOUND: u64 = (V155_UNDER_LOAD_KIB - V155_IDLE_KIB) * HEADROOM * 1024;
/// Reading noise allowed on the after-load reading: 256 pages of 4 KiB, the housekeeping ticks'
/// own churn. The 1.6.0 baseline grew about 100 MiB in the 10 s after load; a node that is still
/// working through a backlog cannot hide under 1 MiB.
const AFTER_SLACK: u64 = 1024 * 1024;

/// The model the calls name, the only lane the rate card prices (priced, as production is: the
/// money custody of every call is on the measured path).
const MODEL: &str = "smoke-model";
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;
const PROMPT_TOKENS: u64 = 7;
const COMPLETION_TOKENS: u64 = 3;

/// The diagnostics whose presence says an audit line went unstamped.
const UNSTAMPED: [&str; 2] = ["BUSBAR-2050", "BUSBAR-2049"];

/// The `pools:` block: the model on the scripted upstream, its lane priced per token, no flat fee.
fn pools() -> String {
    format!(
        "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
         rate_card:\n{}  fees: {{ per_request: 0 }}\n",
        common::llm_card::lane(MODEL, INPUT_UTOK, OUTPUT_UTOK)
    )
}

/// The streamed answer the upstream gives a `stream: true` call: OpenAI chunks, a usage chunk, done.
fn stream_events() -> String {
    let chunk = |delta: &str, finish: &str| {
        format!(
            "data: {{\"id\":\"chatcmpl-smoke\",\"object\":\"chat.completion.chunk\",\"created\":1,\
             \"model\":\"{MODEL}\",\"choices\":[{{\"index\":0,\"delta\":{delta},\
             \"finish_reason\":{finish}}}]}}\n\n"
        )
    };
    let mut out = chunk(r#"{"role":"assistant","content":""}"#, "null");
    for i in 0..4 {
        out.push_str(&chunk(&format!(r#"{{"content":"t{i} "}}"#), "null"));
    }
    out.push_str(&chunk("{}", r#""stop""#));
    out.push_str(&format!(
        "data: {{\"id\":\"chatcmpl-smoke\",\"object\":\"chat.completion.chunk\",\"created\":1,\
         \"model\":\"{MODEL}\",\"choices\":[],\"usage\":{{\"prompt_tokens\":{PROMPT_TOKENS},\
         \"completion_tokens\":{COMPLETION_TOKENS},\"total_tokens\":{}}}}}\n\n",
        PROMPT_TOKENS + COMPLETION_TOKENS
    ));
    out.push_str("data: [DONE]\n\n");
    out
}

/// A mock OpenAI upstream that keeps every connection and answers each request on it: a streamed
/// answer (`text/event-stream`, length-framed so the connection is kept) to a `stream: true` call,
/// the chat completion otherwise.
fn kept_alive_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the upstream");
    let port = listener.local_addr().expect("its address").port();
    let whole = Arc::new(chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS).to_string());
    let streamed = Arc::new(stream_events());
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let (whole, streamed) = (Arc::clone(&whole), Arc::clone(&streamed));
            std::thread::spawn(move || {
                let mut conn = conn;
                let _ = conn.set_nodelay(true);
                while let Some((_, body)) = common::upstream::read_request(&mut conn) {
                    let compact: String = String::from_utf8_lossy(&body)
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    let (kind, body) = if compact.contains("\"stream\":true") {
                        ("text/event-stream", streamed.as_str())
                    } else {
                        ("application/json", whole.as_str())
                    };
                    let answered = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .and_then(|()| conn.flush());
                    if answered.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// One answer read off a kept-alive connection: its status, its (de-chunked) body, and whether the
/// connection is still usable (`false` when the node framed the answer by closing).
fn answer(conn: &mut TcpStream) -> Result<(u16, Vec<u8>, bool), String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut read = |conn: &mut TcpStream, raw: &mut Vec<u8>, what: &str| -> Result<usize, String> {
        let n = conn
            .read(&mut chunk)
            .map_err(|why| format!("reading the answer {what}: {why}"))?;
        raw.extend_from_slice(&chunk[..n]);
        Ok(n)
    };
    let split = loop {
        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break at;
        }
        if read(conn, &mut raw, "head")? == 0 {
            return Err(format!(
                "the node closed the connection before an answer ({} bytes read)",
                raw.len()
            ));
        }
    };
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("an answer without a status line: {head}"))?;
    let field = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    let closes = field("connection").is_some_and(|value| value.eq_ignore_ascii_case("close"));
    let mut body = raw.split_off(split + 4);
    if let Some(len) = field("content-length").and_then(|len| len.parse::<usize>().ok()) {
        while body.len() < len {
            if read(conn, &mut body, "body")? == 0 {
                return Err(format!(
                    "the node closed the connection mid-answer ({status})"
                ));
            }
        }
        return Ok((status, body, !closes));
    }
    if field("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
        while !body.ends_with(b"0\r\n\r\n") {
            if read(conn, &mut body, "chunks")? == 0 {
                return Err(format!(
                    "the node closed the connection mid-stream ({status})"
                ));
            }
        }
        let body = dechunk(&body).map_err(|why| format!("a broken chunked answer: {why}"))?;
        return Ok((status, body, !closes));
    }
    // Framed by close: read to the end; the connection is then spent.
    while read(conn, &mut body, "body to its close")? > 0 {}
    Ok((status, body, false))
}

/// The node's resident memory, in bytes (`VmRSS` of `/proc/<pid>/status`).
fn resident(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("the node's status (the node is still running)");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .map(|kib| kib * 1024)
        .expect("VmRSS in kB")
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// What one client saw.
#[derive(Default)]
struct Tally {
    calls: usize,
    streamed: usize,
    statuses: BTreeMap<u16, usize>,
    /// The first few non-200 answers: when (since load began), the status, the body.
    refused: Vec<String>,
    connection_errors: usize,
    /// The first few connection errors: when, and what.
    errors: Vec<String>,
    /// Streamed 200 answers that never reached `data: [DONE]`.
    cut_streams: usize,
}

/// A kept-alive client of the node's data listener.
fn connect(port: u16) -> std::io::Result<TcpStream> {
    let conn = TcpStream::connect(("127.0.0.1", port))?;
    conn.set_nodelay(true)?;
    conn.set_read_timeout(Some(READ_TIMEOUT))?;
    conn.set_write_timeout(Some(READ_TIMEOUT))?;
    Ok(conn)
}

/// One client: calls back to back until `until` (or `calls` calls, when given), each answer read
/// whole before the next, every [`STREAM_EVERY`]th call streamed.
fn client(
    port: u16,
    plain: &[u8],
    streamed: &[u8],
    began: Instant,
    until: Instant,
    calls: Option<usize>,
) -> Tally {
    let mut tally = Tally::default();
    let mut conn: Option<TcpStream> = None;
    while Instant::now() < until && calls.is_none_or(|calls| tally.calls < calls) {
        let stream = tally.calls % STREAM_EVERY == STREAM_EVERY - 1;
        tally.calls += 1;
        let error = |tally: &mut Tally, why: String| {
            tally.connection_errors += 1;
            if tally.errors.len() < 5 {
                tally
                    .errors
                    .push(format!("at {:?}: {why}", began.elapsed()));
            }
        };
        let mut live = match conn.take() {
            Some(live) => live,
            None => match connect(port) {
                Ok(live) => live,
                Err(why) => {
                    error(&mut tally, format!("connect: {why}"));
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
            },
        };
        if let Err(why) = live.write_all(if stream { streamed } else { plain }) {
            error(&mut tally, format!("send: {why}"));
            continue;
        }
        match answer(&mut live) {
            Err(why) => error(&mut tally, why),
            Ok((status, body, keep)) => {
                *tally.statuses.entry(status).or_default() += 1;
                if status != 200 {
                    if tally.refused.len() < 5 {
                        tally.refused.push(format!(
                            "at {:?}: {status} {}",
                            began.elapsed(),
                            String::from_utf8_lossy(&body)
                        ));
                    }
                } else if stream {
                    tally.streamed += 1;
                    if !String::from_utf8_lossy(&body).contains("data: [DONE]") {
                        tally.cut_streams += 1;
                    }
                }
                if keep {
                    conn = Some(live);
                }
            }
        }
    }
    tally
}

/// A whole `POST /v1/chat/completions` request, kept alive, under `token`.
fn request(port: u16, token: &str, body: &Value) -> Vec<u8> {
    let body = body.to_string();
    format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth}\r\n\
         Content-Type: application/json\r\nContent-Length: {len}\r\n\r\n{body}",
        auth = bearer(token),
        len = body.len()
    )
    .into_bytes()
}

/// What every client of one run saw, together.
struct Summary {
    calls: usize,
    streamed: usize,
    statuses: BTreeMap<u16, usize>,
    errors: usize,
    cut: usize,
    refused: Vec<String>,
    first_errors: Vec<String>,
}

impl Summary {
    fn of(tallies: &[Tally]) -> Summary {
        let mut statuses: BTreeMap<u16, usize> = BTreeMap::new();
        for tally in tallies {
            for (status, n) in &tally.statuses {
                *statuses.entry(*status).or_default() += n;
            }
        }
        Summary {
            calls: tallies.iter().map(|t| t.calls).sum(),
            streamed: tallies.iter().map(|t| t.streamed).sum(),
            statuses,
            errors: tallies.iter().map(|t| t.connection_errors).sum(),
            cut: tallies.iter().map(|t| t.cut_streams).sum(),
            refused: tallies
                .iter()
                .flat_map(|t| t.refused.iter().cloned())
                .take(5)
                .collect(),
            first_errors: tallies
                .iter()
                .flat_map(|t| t.errors.iter().cloned())
                .take(5)
                .collect(),
        }
    }
}

/// The jemalloc options variable. `.cargo/config.toml` `[env]` sets it for test processes
/// (`dirty_decay_ms:-1,muzzy_decay_ms:-1`, so the Q24 wipe proofs can read freed memory back), and a
/// node a test boots inherits the test process's environment.
const ALLOCATOR_CONF: &str = "_RJEM_MALLOC_CONF";

/// The node the load smoke judges: the model on the scripted upstream at `upstream`, on the shipped
/// allocator settings (an empty value names no option: the build's own `malloc_conf` stands, the
/// test process's decay-off value does not reach the node).
fn deployment(tag: &str, upstream: u16) -> Deployment {
    Deployment::new(tag)
        .env(ALLOCATOR_CONF, "")
        .keyless_provider("mock", "openai", &format!("http://127.0.0.1:{upstream}"))
        .section(&pools())
}

/// The load smoke judges the shipped binary's memory, so its node runs the shipped allocator: no
/// decay override from the test process. With decay off jemalloc returns no freed page, so the
/// node could never give back what load used, and its growth was read against 1.5.5's release
/// figure with every page load ever touched still resident.
#[test]
fn e2e_load_smoke_node_runs_the_shipped_allocator_settings() {
    let node = deployment("load-smoke-allocator", kept_alive_upstream()).boot();
    let environ = std::fs::read(format!("/proc/{}/environ", node.pid()))
        .expect("the node's environment (the node is still running)");
    let overrides: Vec<String> = environ
        .split(|byte| *byte == 0)
        .map(String::from_utf8_lossy)
        .filter_map(|entry| {
            entry
                .strip_prefix(ALLOCATOR_CONF)
                .and_then(|rest| rest.strip_prefix('='))
                .map(str::to_owned)
        })
        .filter(|conf| conf.contains("decay_ms:-1"))
        .collect();
    assert!(
        overrides.is_empty(),
        "the load smoke's node runs with jemalloc's page return turned off \
         ({ALLOCATOR_CONF}={overrides:?}), not the shipped allocator settings"
    );
}

#[test]
fn e2e_load_smoke_sixty_seconds_at_c8_is_served_whole_and_memory_is_given_back() {
    let upstream = kept_alive_upstream();
    // The 60 s windows read BUSBAR_LOOP_WINDOW_S (unset = the full 60 s).
    let load = common::loop_window();
    // DIAGNOSTIC (LOADSMOKE-DIAG): remove in the round that fixes the cause. The node records its
    // heap (jemalloc profiler, test-built binary only), so a failing memory bound names its sites.
    let mut heap = load_smoke_heap::HeapDiag::start();
    let (allocator, allocator_conf) = heap.conf();
    let node = deployment("load-smoke", upstream)
        .env(allocator, &allocator_conf)
        .boot();
    // Key access is deny by default: the key is granted every pool.
    let key = node.mint(&json!({ "name": "load-smoke", "allowed_pools": ["*"] }));
    let plain_call = Arc::new(request(
        node.data,
        &key.token,
        &json!({ "model": MODEL, "messages": [{ "role": "user", "content": "hi" }] }),
    ));
    let streamed_call = Arc::new(request(
        node.data,
        &key.token,
        &json!({
            "model": MODEL, "stream": true, "stream_options": { "include_usage": true },
            "messages": [{ "role": "user", "content": "hi" }]
        }),
    ));
    let port = node.data;
    let run = |until: Duration, calls: Option<usize>| -> Vec<Tally> {
        let began = Instant::now();
        let until = began + until;
        let clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let (plain, streamed) = (Arc::clone(&plain_call), Arc::clone(&streamed_call));
                std::thread::spawn(move || client(port, &plain, &streamed, began, until, calls))
            })
            .collect();
        clients
            .into_iter()
            .map(|client| client.join().expect("a client did not panic"))
            .collect()
    };
    // 1. Warm, rest, read.
    let warm_tallies = run(load, Some(WARM.div_ceil(CLIENTS)));
    let Summary {
        calls,
        statuses,
        errors,
        refused,
        first_errors,
        ..
    } = Summary::of(&warm_tallies);
    assert!(
        errors == 0 && statuses.keys().all(|status| *status == 200),
        "the {calls} warm calls are served: statuses {statuses:?}, {errors} connection errors \
         {first_errors:?}, refusals {refused:?}"
    );
    std::thread::sleep(REST);
    let warm = resident(node.pid());
    heap.mark_warm();

    // 2. A minute of sustained load.
    let started = Instant::now();
    let tallies = run(load, None);
    let loaded_for = started.elapsed();
    let end = resident(node.pid());
    heap.mark_end();
    // DIAGNOSTIC (LOADSMOKE-DIAG): when the growth bound below fails, its sites are read beside the
    // after-load watch. Remove in the round that fixes the cause.
    let heap_report = (end >= warm + LOAD_GROWTH_BOUND).then(|| {
        heap.report(
            node.pid(),
            common::boot::exe(),
            end.saturating_sub(warm),
            node.log(),
        )
    });
    let Summary {
        calls,
        streamed,
        statuses,
        errors,
        cut,
        refused,
        first_errors,
    } = Summary::of(&tallies);

    // 4. Watch the node for AFTER with nothing to do.
    let mut samples = Vec::new();
    let watched = Instant::now();
    while watched.elapsed() < AFTER {
        std::thread::sleep(Duration::from_secs(1));
        samples.push(resident(node.pid()) / (1024 * 1024));
    }
    let after = resident(node.pid());
    let _ = writeln!(
        std::io::stderr(),
        "e2e_load_smoke: {calls} calls ({streamed} streamed whole) in {loaded_for:?} at c={CLIENTS}, \
         about {} rps; statuses {statuses:?}; {errors} connection errors; VmRSS warm {:.1} MiB, \
         end of load {:.1} MiB, {AFTER:?} after {:.1} MiB (each second, MiB: {samples:?})",
        calls as u64 * 1000 / loaded_for.as_millis().max(1) as u64,
        mib(warm),
        mib(end),
        mib(after)
    );

    assert!(
        statuses.keys().all(|status| *status == 200),
        "every call of {load:?} of load at c={CLIENTS} is served 200 (zero 5xx, zero refusals): \
         statuses {statuses:?} of {calls} calls; first refusals {refused:?}"
    );
    assert_eq!(
        errors, 0,
        "no client sees a connection error under load ({calls} calls); first errors {first_errors:?}"
    );
    assert_eq!(
        cut, 0,
        "every streamed 200 answer reaches `data: [DONE]` ({streamed} streamed)"
    );
    let heap_report = heap_report.map_or_else(String::new, |report| {
        report
            .join()
            .unwrap_or_else(|_| "\nHEAP DIAG: the report panicked".to_owned())
    });
    assert!(
        end < warm + LOAD_GROWTH_BOUND,
        "the node's resident memory grew {:.1} MiB under {load:?} of load ({:.1} MiB warm, {:.1} MiB \
         at the end), not under {:.1} MiB (1.5.5's 13.6 MiB growth from idle to sustained load, \
         times {HEADROOM}){heap_report}",
        mib(end.saturating_sub(warm)),
        mib(warm),
        mib(end),
        mib(LOAD_GROWTH_BOUND)
    );
    assert!(
        after <= end + AFTER_SLACK,
        "the node's resident memory is still growing after load: {:.1} MiB at the end of load, \
         {:.1} MiB {AFTER:?} later (each second, MiB: {samples:?})",
        mib(end),
        mib(after)
    );
    let log = node.log();
    let unstamped: Vec<&str> = log
        .lines()
        .filter(|line| UNSTAMPED.iter().any(|code| line.contains(code)))
        .take(5)
        .collect();
    assert!(
        unstamped.is_empty(),
        "every audit line of the run is stamped: the node logged {unstamped:?}"
    );
}
