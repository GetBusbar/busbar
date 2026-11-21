// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RSS-PER-CALL: a served, priced, settled chat call leaves nothing behind in the node's process
//! memory. Driven on the shared native-listener fixture (`native_listener_fixture.rs`): the real
//! native data listener, the application Store (a separately built image whose rows live outside
//! this process's allocator), its money book and the linked LLM plane serving one priced model
//! from a kept-alive loopback upstream, called by the anonymous caller granted its one pool (the
//! keyed fixture, `with_native_fixture_serving`, is refused at boot on the line by BUSBAR-3115:
//! no admin credential can mint a key).
//!
//! The 50,000-call soak of CHAT-8K-CAP (`wip/CHAT-8K-CAP-soak`) measured the node's resident
//! memory growing about 2 KB a call, against the soak's bound of 8 MiB over 40,000 calls (under
//! 210 bytes a call). This test counts the process's live heap bytes (the test build's counting
//! allocator, `crate::GLOBAL`) instead of `VmRSS`: after [`WARM`] calls, every one of them
//! answered, retired and settled, and again after [`CALLS`] more. The bytes still held per call
//! between the two readings stay under the soak's own bound, [`PER_CALL_BOUND`]. Bounded
//! structures (the audit ring of `AUDIT_RING` records, pools, caches) are full before the first
//! reading: [`WARM`] is past the largest of them a call fills one entry of.

use super::*;

use crate::native_listener_fixture::{
    llm_lane_units, with_native_fixture, Deployment, NativeFixture, RateCard,
};

/// The model the fixture's plane serves, the only lane the card prices.
const MODEL: &str = "fixture-model";
/// The deployment's one pool, the anonymous caller's whole grant.
const POOL: &str = "retained";
/// The calls before the first reading: past the audit ring (`AUDIT_RING`, 1,024 records), the
/// largest bounded structure a served call adds one entry to.
const WARM: usize = 1_100;
/// The calls between the two readings.
const CALLS: usize = 600;
/// Calls in flight at once, each client on its own kept-alive connection.
const CLIENTS: usize = 4;
/// The soak's bound (CHAT-8K-CAP, card SPEED-USAGECUST's number): 8 MiB over 40,000 calls.
const PER_CALL_BOUND: i128 = 8 * 1024 * 1024 / 40_000;
/// How long the node is given to retire and settle what it served before a reading: unit
/// settlement in a debug build costs about 30 ms a unit (job 73603), so [`WARM`] units take about
/// 35 s.
const SETTLE: Duration = Duration::from_secs(45);

/// Connections the upstream has accepted, and how many of them are still open.
static UPSTREAM_ACCEPTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static UPSTREAM_OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The chat answer the upstream gives every call.
const ANSWER: &str = r#"{"id":"chatcmpl-retained","object":"chat.completion","created":1,"model":"fixture-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}"#;

/// A loopback upstream that keeps every connection and answers each request on it with
/// [`ANSWER`].
async fn kept_alive_upstream() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback upstream");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            UPSTREAM_ACCEPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            UPSTREAM_OPEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                struct Closed;
                impl Drop for Closed {
                    fn drop(&mut self) {
                        UPSTREAM_OPEN.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                let _closed = Closed;
                let mut buffered = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let head = loop {
                        if let Some(at) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match conn.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let length = String::from_utf8_lossy(&buffered[..head])
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while buffered.len() < head + length {
                        match conn.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
                        }
                    }
                    buffered.drain(..head + length);
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\n\r\n{ANSWER}",
                        ANSWER.len()
                    );
                    if conn.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    url
}

/// [`MODEL`] on the loopback `upstream` (plaintext, under the plane's own audited acceptance),
/// priced by `card`, in the pool [`POOL`], which is the anonymous caller's whole grant.
fn deployment(card: RateCard, upstream: &str) -> Deployment {
    Deployment {
        card,
        sections: format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ \
             allowed_pools: [{POOL}] }}\nproviders:\n  upstream:\n    api_key: none\npools:\n  \
             models:\n    {MODEL}:\n      provider: upstream\n  insecure_transport: {{ accept: \
             plaintext, reason: \"loopback scripted upstream\" }}\n  {POOL}:\n    members:\n      \
             - {{ model: {MODEL} }}\n"
        ),
        catalog: format!(
            "upstream:\n  protocol: openai\n  base_url: {upstream:?}\n  error_map: {{}}\n"
        ),
    }
}

/// The process's live heap bytes, as the counting allocator sees them: bytes allocated less bytes
/// freed. `stats_alloc` already books a `realloc`'s growth in `bytes_allocated` and its shrink in
/// `bytes_deallocated`; `bytes_reallocated` is the same net change again, so adding it would count
/// every grown block twice and never take the growth back when the block is freed.
fn live_heap() -> i128 {
    let stats = crate::GLOBAL.stats();
    stats.bytes_allocated as i128 - stats.bytes_deallocated as i128
}

/// `calls` anonymous chat calls naming `model`, [`CLIENTS`] at a time: every one is served (200)
/// when `served`, every one refused otherwise.
async fn serve(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    model: &'static str,
    served: bool,
    calls: usize,
) {
    let mut clients = tokio::task::JoinSet::new();
    for lane in 0..CLIENTS {
        let client = client.clone();
        let share = calls / CLIENTS + usize::from(lane < calls % CLIENTS);
        clients.spawn(async move {
            for _ in 0..share {
                let response = client
                    .post(format!("http://{addr}/v1/chat/completions"))
                    .json(&serde_json::json!({
                        "model": model,
                        "messages": [{"role": "user", "content": "hi"}],
                    }))
                    .send()
                    .await
                    .expect("the chat call is answered");
                let answered = response.status();
                let body = response.bytes().await.expect("the whole answer reads");
                assert_eq!(
                    answered == 200,
                    served,
                    "every call is served (200) or every call refused ({answered}): {}",
                    String::from_utf8_lossy(&body)
                );
            }
        });
    }
    while let Some(joined) = clients.join_next().await {
        joined.expect("a client finishes its calls");
    }
}

/// Drive the node until every unit it served is retired and the money book has nothing
/// unsettled (bounded by [`SETTLE`]): the budget flusher's unit checkpoint pass and the node's
/// retirement pulse, run here as well as on their own ticks, so the reading measures what a
/// settled node keeps, not the settlement backlog. Then the live heap bytes, and what the node
/// still held (units installed, the retirement joins they lack, money units open, the journal's
/// unflushed records, whether the money book reports anything unsettled, the last flush error).
async fn settled_heap(fixture: &NativeFixture) -> (i128, String) {
    let governance = fixture
        .app
        .load()
        .governance
        .clone()
        .expect("the App governs its money on the application Store");
    let started = std::time::Instant::now();
    let mut flushed = None;
    let mut cursor = None;
    // The heap each step left behind over the loop: the unit checkpoint pass, the retirement pulse.
    let (mut by_flush, mut by_drive) = (0i128, 0i128);
    let settled = tokio::time::timeout(SETTLE, async {
        while fixture.node.native_pending() != 0
            || fixture.node.terminal_pending() != 0
            || governance.has_unsettled_persistence()
        {
            let at = live_heap();
            flushed = governance.flush_unit_checkpoints().await.err();
            let flushed_at = live_heap();
            fixture.node.drive_native(&mut cursor).await;
            by_flush += flushed_at - at;
            by_drive += live_heap() - flushed_at;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok();
    let pool = busbar_plugin_abi::host_side::Pool::global();
    let held = format!(
        "settled: {settled} in {:?}, installed {}, terminal {}, open {}, journal {}, \
         unsettled {}, last flush error {flushed:?}, live tasks {}, upstream {} accepted {} \
         open\n    heap left by the checkpoint pass {by_flush} B, by the retirement pulse \
         {by_drive} B, by flush phase {:?}\n    pool misses {} drops {} queued {:?}, journal \
         next seq {}",
        started.elapsed(),
        fixture.node.native_pending(),
        fixture.node.terminal_pending(),
        fixture.node.native_open_unit_count(),
        fixture.book.runtime_journal.pending_records(),
        governance.has_unsettled_persistence(),
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        UPSTREAM_ACCEPTED.load(std::sync::atomic::Ordering::Relaxed),
        UPSTREAM_OPEN.load(std::sync::atomic::Ordering::Relaxed),
        busbar_kernel::heap_probe::take(),
        pool.misses(),
        pool.drops(),
        pool.queued(),
        fixture.book.runtime_journal.next_seq(),
    );
    // The node's own pulses after the last settlement (audit queue, notary) run once more.
    tokio::time::sleep(Duration::from_millis(500)).await;
    (live_heap(), held)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_served_priced_call_leaves_no_memory_behind() {
    // DIAGNOSTIC (RSS-PER-CALL, removed before landing): the flush phases read the live heap.
    let _ = busbar_kernel::heap_probe::READ.set(live_heap);
    let upstream = kept_alive_upstream().await;
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(2000, 8000, 0, 2000) } }),
        per_request_fee: 0,
    };
    with_native_fixture(deployment(card, &upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(CLIENTS)
            .build()
            .expect("the client builds");

        serve(&client, addr, POOL, true, WARM).await;
        let (warm, warm_held) = settled_heap(&fixture).await;
        let warm_sizes = busbar_contract::size_census::snapshot();
        // Bisection: refused calls (no route serves the model: sealed and audited, no upstream,
        // no money) before the priced ones.
        busbar_contract::size_census::TRACE.store(true, std::sync::atomic::Ordering::Relaxed);
        serve(&client, addr, "no-such-model", false, CALLS).await;
        let (refused, refused_held) = settled_heap(&fixture).await;
        busbar_contract::size_census::TRACE.store(false, std::sync::atomic::Ordering::Relaxed);
        let refused_stacks = busbar_contract::size_census::take_stacks();
        for (stack, count, bytes) in refused_stacks.iter().take(12) {
            println!("native_retained_memory: refused live stack x{count} {bytes} B:\n{stack}");
        }
        let refused_sizes = busbar_contract::size_census::snapshot();
        let per_refused = (refused - warm) / CALLS as i128;
        let warm = refused;
        busbar_contract::size_census::TRACE.store(true, std::sync::atomic::Ordering::Relaxed);
        serve(&client, addr, POOL, true, CALLS).await;
        let served_unsettled = live_heap();
        let unsettled_sizes = busbar_contract::size_census::snapshot();
        let (last, last_held) = settled_heap(&fixture).await;
        let last_sizes = busbar_contract::size_census::snapshot();
        busbar_contract::size_census::TRACE.store(false, std::sync::atomic::Ordering::Relaxed);
        let served_stacks = busbar_contract::size_census::take_stacks();
        for (stack, count, bytes) in served_stacks.iter().take(12) {
            println!("native_retained_memory: served live stack x{count} {bytes} B:\n{stack}");
        }
        // DIAGNOSTIC (RSS-PER-CALL, removed before landing): the most retained stacks lead the
        // failure so its first line names them.
        let top = |stacks: &[(String, u32, usize)]| {
            stacks
                .iter()
                .take(3)
                .map(|(stack, count, bytes)| {
                    format!(
                        "x{count} {bytes} B {}",
                        busbar_contract::size_census::headline(stack)
                    )
                })
                .collect::<Vec<_>>()
                .join(" ; ")
        };
        let (refused_top, served_top) = (top(&refused_stacks), top(&served_stacks));
        // Idle: nothing served, nothing to settle; whatever grows now grows with time.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let idle = live_heap();
        println!(
            "native_retained_memory: {} B grown over 5 s idle, journal at {}",
            idle - last,
            fixture.book.runtime_journal.next_seq()
        );
        println!("native_retained_memory: after {WARM} warm calls: {warm} B, {warm_held}");
        println!("native_retained_memory: {per_refused} B a refused call: {refused_held}");
        for line in busbar_contract::size_census::grown(&warm_sizes, &refused_sizes, 12) {
            println!("native_retained_memory: refused grew {line}");
        }
        println!(
            "native_retained_memory: {} B a served call before settling, {} B a call by settling",
            (served_unsettled - warm) / CALLS as i128,
            (last - served_unsettled) / CALLS as i128
        );
        for line in busbar_contract::size_census::grown(&refused_sizes, &unsettled_sizes, 12) {
            println!("native_retained_memory: serving grew {line}");
        }
        for line in busbar_contract::size_census::grown(&unsettled_sizes, &last_sizes, 12) {
            println!("native_retained_memory: settling grew {line}");
        }
        for line in busbar_contract::size_census::grown(&refused_sizes, &last_sizes, 16) {
            println!("native_retained_memory: served and settled grew {line}");
        }

        let per_call = (last - warm) / CALLS as i128;
        println!("native_retained_memory: after {CALLS} served calls: {last} B, {last_held}");
        println!("native_retained_memory: {per_call} B a served call");
        assert!(
            per_call < PER_CALL_BOUND,
            "live big: served {served_top} | refused {refused_top} | each served call left \
             {per_call} B of live heap behind (bound {PER_CALL_BOUND} B; a \
             refused call {per_refused} B): \
             {warm} B after {WARM} calls ({warm_held}), {last} B after {CALLS} more \
             ({last_held})"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
