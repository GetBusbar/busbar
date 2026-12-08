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
             allowed_pools: [{POOL}] }}\nproviders:\n  upstream:\n    api_key: none\n    allow_private: true\npools:\n  \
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
                    .json(&busbar_contract::json::json!({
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
/// unsettled (bounded by [`SETTLE`]): the node's retirement pulse, run here as well as on its own
/// tick, so the reading measures what a settled node keeps, not the settlement backlog (the unit
/// checkpoint pass is gone with unit custody, DEL6 D2). Then the live heap bytes, and what the node
/// still held (units installed, the retirement joins they lack, money units open, the journal's
/// unflushed records, whether the money book reports anything unsettled).
async fn settled_heap(fixture: &NativeFixture) -> (i128, String) {
    let governance = fixture
        .app
        .load()
        .governance
        .clone()
        .expect("the App governs its money on the application Store");
    let started = std::time::Instant::now();
    let mut cursor = None;
    // The heap the retirement pulse left behind over the loop.
    let mut by_drive = 0i128;
    let settled = tokio::time::timeout(SETTLE, async {
        while fixture.node.native_pending() != 0
            || fixture.node.terminal_pending() != 0
            || governance.has_unsettled_persistence()
        {
            let at = live_heap();
            fixture.node.drive_native(&mut cursor).await;
            by_drive += live_heap() - at;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok();
    let pool = busbar_plugin_sdk::host_side::BufQueues::global();
    let held = format!(
        "settled: {settled} in {:?}, installed {}, terminal {}, open {}, journal {}, \
         unsettled {}, live tasks {}, upstream {} accepted {} open\n    heap left by the \
         retirement pulse {by_drive} B\n    pool misses {} drops {}, journal next seq {}",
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
        pool.misses(),
        pool.drops(),
        fixture.book.runtime_journal.next_seq(),
    );
    // The node's own pulses after the last settlement (audit queue, notary) run once more.
    tokio::time::sleep(Duration::from_millis(500)).await;
    (live_heap(), held)
}

// PERF-CAP: live heap bytes left per served call (ci/perf-cap-tests.txt).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_served_priced_call_leaves_no_memory_behind() {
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
        // Refused calls (no route serves the model: sealed and audited, no upstream, no money)
        // before the priced ones: what a refused call keeps is named beside a served call's.
        serve(&client, addr, "no-such-model", false, CALLS).await;
        let (refused, refused_held) = settled_heap(&fixture).await;
        let per_refused = (refused - warm) / CALLS as i128;
        serve(&client, addr, POOL, true, CALLS).await;
        let (last, last_held) = settled_heap(&fixture).await;

        let per_call = (last - refused) / CALLS as i128;
        assert!(
            per_call < PER_CALL_BOUND,
            "each served call left {per_call} B of live heap behind (bound {PER_CALL_BOUND} B; a \
             refused call {per_refused} B ({refused_held})): {warm} B after {WARM} calls \
             ({warm_held}), {last} B after {CALLS} more ({last_held})"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// PERF-1 B (T-B1): a slow notary holds a finished unit's bytes, never its place. With
/// `max_inbound_concurrent: 1` the gateway has one Data place (the Operator reserve sits above it)
/// and the notary signs no page, so no unit can retire: 100 sequential calls are each answered
/// 200, the place is back as each answer is delivered, the book holds all 100 finished units and
/// what they keep charged is bytes, at most [`RETAINED_UNIT_BYTES`] each. A unit that kept its
/// request's place until it retired turned any durability delay into 503 "gateway full" at
/// concurrency 1.
///
/// [`RETAINED_UNIT_BYTES`]: crate::root::plane_node::RETAINED_UNIT_BYTES
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_unit_gives_its_place_back_while_the_notary_holds_its_receipt() {
    use crate::root::plane_node::RETAINED_UNIT_BYTES;
    const UNITS: usize = 100;
    assert_eq!(
        RETAINED_UNIT_BYTES, 16384,
        "the published per-unit ceiling is 16 KiB"
    );
    let upstream = kept_alive_upstream().await;
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(2000, 8000, 0, 2000) } }),
        per_request_fee: 0,
    };
    let mut deployment = deployment(card, &upstream);
    deployment
        .sections
        .push_str("limits:\n  max_inbound_concurrent: 1\n");
    with_native_fixture(deployment, |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(1)
            .build()
            .expect("the client builds");

        crate::root::durability::notary::hold_pages(true);
        let held = fixture.node.native_pending();
        let (_, charged_before) = fixture.admission.used();
        for call in 0..UNITS {
            let response = client
                .post(format!("http://{addr}/v1/chat/completions"))
                .json(&busbar_contract::json::json!({
                    "model": POOL,
                    "messages": [{"role": "user", "content": "hi"}],
                }))
                .send()
                .await
                .expect("the chat call is answered");
            let status = response.status();
            let body = response.bytes().await.expect("the whole answer reads");
            assert_eq!(
                status,
                200,
                "call {call} of {UNITS}, one place and the notary held, was answered {status} \
                 ({} places in use, {} units held): {}",
                fixture.admission.places_in_use(),
                fixture.node.native_pending(),
                String::from_utf8_lossy(&body)
            );
            // The unit's end runs beside its delivered answer: its place is back soon after.
            let freed = tokio::time::timeout(Duration::from_secs(5), async {
                while fixture.admission.places_in_use() != 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok();
            assert!(
                freed,
                "call {call}: its delivered unit still holds its place ({} places in use, {} \
                 units held)",
                fixture.admission.places_in_use(),
                fixture.node.native_pending()
            );
        }
        assert_eq!(
            fixture.node.native_pending(),
            held + UNITS,
            "with the notary held every finished unit stays retained"
        );
        let (_, charged_after) = fixture.admission.used();
        let charged = charged_after.saturating_sub(charged_before);
        assert!(
            charged > 0 && charged <= UNITS * 16384,
            "{UNITS} retained units keep {charged} B charged to the Data account (bound \
             {RETAINED_UNIT_BYTES} B each)"
        );

        // The notary resumes: every unit retires and settles.
        crate::root::durability::notary::hold_pages(false);
        let (_, settled) = settled_heap(&fixture).await;
        assert_eq!(
            fixture.node.native_pending(),
            0,
            "the units retire once the notary resumes ({settled})"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// LOADSMOKE-2: a finished unit leaves the Node book as soon as its last join holds. On the cold
/// path that join is money's: the batch holding its unit's tail commits two money ticks after it
/// was handed (100 ms each by default), well after its journal and notary joins, so the
/// retirement pass that finds it joinable finds its money held and parks it for re-examination.
/// Re-examined only on the upkeep's 1 s tick (`FLUSH_INTERVAL`), every finished unit waited up to
/// a second more in the book, and the book held a second or more of served units under load
/// (e2e_load_smoke: +52 MiB of live heap over a minute at 1,421 calls a second, its sites the
/// retained units', against a 54.5 MiB resident bound). Calls one at a time, each sent once the
/// previous unit retired: none waits for the upkeep's next tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_unit_retires_once_its_money_commits_not_on_the_next_upkeep_tick() {
    const UNITS: usize = 6;
    // Under the upkeep's 1 s tick, over two 100 ms money ticks and the retirement pass.
    const RETIRED_WITHIN: Duration = Duration::from_millis(750);
    let upstream = kept_alive_upstream().await;
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(2000, 8000, 0, 2000) } }),
        per_request_fee: 0,
    };
    with_native_fixture(deployment(card, &upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(1)
            .build()
            .expect("the client builds");

        let held = fixture.node.native_pending();
        let mut waited = Vec::with_capacity(UNITS);
        for call in 0..UNITS {
            let response = client
                .post(format!("http://{addr}/v1/chat/completions"))
                .json(&busbar_contract::json::json!({
                    "model": POOL,
                    "messages": [{"role": "user", "content": "hi"}],
                }))
                .send()
                .await
                .expect("the chat call is answered");
            let status = response.status();
            let body = response.bytes().await.expect("the whole answer reads");
            assert_eq!(
                status,
                200,
                "call {call} of {UNITS} is served: {}",
                String::from_utf8_lossy(&body)
            );
            let answered = std::time::Instant::now();
            // The node's own upkeep retires it: nothing here drives a pass.
            let retired = tokio::time::timeout(Duration::from_secs(5), async {
                while fixture.node.native_pending() > held {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok();
            assert!(
                retired,
                "call {call}: its finished unit never left the book ({} units held)",
                fixture.node.native_pending()
            );
            waited.push(answered.elapsed());
        }
        assert!(
            waited.iter().all(|waited| *waited < RETIRED_WITHIN),
            "a finished unit stayed in the book after its answer, each call's wait {waited:?}, \
             not under {RETIRED_WITHIN:?}: its money committed within two money ticks, and it \
             waited for the upkeep's next 1 s tick to be re-examined"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
