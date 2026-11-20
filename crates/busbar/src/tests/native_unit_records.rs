// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, LEDGER M-7 (PROOF-084): every native unit the node answers, served or refused, seals
//! exactly one audit record on the one chain, through `NodeEndPost`, and only once its terminal
//! stage is accepted. Driven end to end on the shared native-listener fixture
//! (`native_listener_fixture.rs`): a real socket, the application Store, its money book, the
//! node the listener posts to, and the linked LLM plane serving one model on a loopback upstream.
//!
//! The record halves PROOF-091 / OWED-095 (P095-23) route here, one case each, in this order on
//! one fixture (the journal-refusal case is last: `stop_staging` cannot be undone):
//!
//! | case | OWED-095 | cut-root/TESTS.tsv |
//! |---|---|---|
//! | [`served`]: one Completed record, keyed by the answer's `x-request-id`, billed End | P:12, P:23 | 436/445, 451 |
//! | [`failed_upstream`]: one Failed record, the unit retired | P:13, P:15 | 437/446, 439 |
//! | [`client_gone`]: a dropped stream seals one Aborted(ClientGone) record, no duplicate | P:9 | 405 |
//! | [`pulses_after_retirement`]: a pulse that finds the entry gone or replaced retires nothing, seals nothing | P:11 | 435 |
//! | [`refused_terminal_stage`]: a completed unit whose stage is refused stays installed, no record, not retired | P:22, P:28, P:29 | 448, 462, 463 |
//!
//! P:8 (cut-root 391, a failed session attachment seals one Refused(HandoffMismatch) record) needs
//! an upgrade-capable carrier on the fixture (the ws transport test library, not provisioned):
//! carried by the NEEDS row that names this file.

use super::*;

use crate::native_listener_fixture::{
    the_rest_free, with_native_fixture_serving, NativeFixture, RateCard, SERVING_POOL,
};
use crate::root::units_admin::{AuditView, NodeAudit};
use busbar_contract::caps::{Abort, Outcome, ReasonCode};
use busbar_kernel_audit::AuditRecord;

/// The model the fixture's plane serves, keyed in the stated card.
const MODEL: &str = "fixture-model";
/// The flat fee the card states (cents per request): the record of every billed unit carries it.
const PER_REQUEST_FEE: i64 = 1;
/// How many bounded pulses a unit is given to retire before the test calls it stuck.
const PULSES: usize = 200;

/// Every record on the node's one chain, in chain order.
fn chain(fixture: &NativeFixture) -> Vec<AuditRecord> {
    let mut held = Vec::new();
    NodeAudit::new(Arc::clone(&fixture.book.durability)).read(&mut |_, records| {
        held = records.map(<[_]>::to_vec).unwrap_or_default();
    });
    held
}

/// The records sealed for the unit whose answer carried `request_id`.
fn sealed_for<'a>(
    fixture: &NativeFixture,
    records: &'a [AuditRecord],
    request_id: &str,
) -> Vec<&'a AuditRecord> {
    records
        .iter()
        .filter(|record| {
            fixture
                .node
                .unit_id(record.what.unit_key)
                .is_some_and(|id| id.to_string() == request_id)
        })
        .collect()
}

/// Pulse the node until no native unit is installed and its terminal book is empty; panics if
/// it never empties. The served seats' own ticks pulse it too.
async fn retire_all(fixture: &NativeFixture) {
    let mut cursor = None;
    for _ in 0..PULSES {
        if fixture.node.native_pending() == 0 && fixture.node.terminal_pending() == 0 {
            return;
        }
        fixture.node.drive_native(&mut cursor).await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!(
        "the units never retired in {PULSES} pulses: {} installed, {} in the terminal book",
        fixture.node.native_pending(),
        fixture.node.terminal_pending()
    );
}

/// The chain once a unit's record had its bound to land (`before` is the length it grows from):
/// then a settle, so a second record cannot hide behind the first.
async fn chain_after(fixture: &NativeFixture, before: usize) -> Vec<AuditRecord> {
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while chain(fixture).len() <= before {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    chain(fixture)
}

/// The one record sealed for `request_id`, asserted unique and contiguous on the chain.
async fn exactly_one(
    fixture: &NativeFixture,
    before: usize,
    request_id: &str,
    case: &str,
) -> AuditRecord {
    let records = chain_after(fixture, before).await;
    assert_eq!(
        records.len(),
        before + 1,
        "{case}: the unit sealed {} records on the chain; one per unit",
        records.len() - before
    );
    let mine = sealed_for(fixture, &records, request_id);
    assert_eq!(
        mine.len(),
        1,
        "{case}: {} records name unit {request_id}",
        mine.len()
    );
    let record = mine[0].clone();
    assert_eq!(
        record.seq, records[before].seq,
        "{case}: the unit's record is the next link of the one chain"
    );
    record
}

/// A chat request on `key` for the fixture's model; `stream` asks for SSE.
fn chat(addr: std::net::SocketAddr, key: &str, stream: bool) -> reqwest::RequestBuilder {
    reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(key)
        .json(&busbar_contract::json::json!({
            "model": SERVING_POOL,
            "stream": stream,
            "messages": [{"role": "user", "content": "ping"}],
        }))
}

fn request_id(response: &reqwest::Response) -> String {
    response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("every answer of an opened unit names it")
        .to_owned()
}

/// How the loopback upstream answers the next request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Upstream {
    /// A whole chat completion with usage.
    Answer,
    /// An SSE head and one event, then held open until the client goes.
    Hold,
    /// A 500.
    Fail,
}

/// A loopback OpenAI-shaped upstream answering per the shared mode.
async fn upstream(mode: Arc<std::sync::Mutex<Upstream>>) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the loopback upstream");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let mode = *mode.lock().unwrap();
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
                match mode {
                    Upstream::Answer => {
                        let body = busbar_contract::json::json!({
                            "id": "chatcmpl-1",
                            "object": "chat.completion",
                            "model": MODEL,
                            "choices": [{"index": 0, "finish_reason": "stop",
                                "message": {"role": "assistant", "content": "pong"}}],
                            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
                        })
                        .to_string();
                        let _ = conn
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    Upstream::Hold => {
                        let event = "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\
                                     \"choices\":[{\"index\":0,\"delta\":{\"content\":\"po\"}}]}\n\n";
                        let _ = conn
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                                     transfer-encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
                                    event.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        // Held until the gateway cuts the upstream after its client went.
                        let mut rest = [0u8; 64];
                        while conn.read(&mut rest).await.unwrap_or(0) != 0 {}
                    }
                    Upstream::Fail => {
                        let _ = conn
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\
                                  connection: close\r\n\r\n",
                            )
                            .await;
                    }
                }
            });
        }
    });
    (url, task)
}

/// A served unit: one Completed record keyed by its answer's id, billed as an ordinary End.
async fn served(fixture: &NativeFixture, addr: std::net::SocketAddr, key: &str) {
    let before = chain(fixture).len();
    let response = chat(addr, key, false)
        .send()
        .await
        .expect("the unit is answered");
    let status = response.status();
    let id = response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.bytes().await.expect("the whole answer reads");
    assert_eq!(
        status,
        200,
        "the plane serves the pool: {}",
        String::from_utf8_lossy(&body)
    );
    let id = id.expect("every answer of an opened unit names it");
    retire_all(fixture).await;
    let record = exactly_one(fixture, before, &id, "served").await;
    assert_eq!(record.outcome.unit_end, Outcome::Completed);
    let billing = record
        .unit
        .billing
        .as_ref()
        .expect("a billed unit's record carries its billing facts");
    assert_eq!(
        billing.facts().disposition,
        busbar_kernel_audit::record::billing::BillingDisposition::End
    );
    assert!(billing.facts().far_end_answered && billing.facts().caller_bytes_committed);
}

/// An upstream failure: the unit still seals one record, and it is not Completed.
async fn failed_upstream(fixture: &NativeFixture, addr: std::net::SocketAddr, key: &str) {
    let before = chain(fixture).len();
    let response = chat(addr, key, false)
        .send()
        .await
        .expect("the unit is answered");
    assert!(
        !response.status().is_success(),
        "a failed upstream is not served as success"
    );
    let id = request_id(&response);
    let _ = response.bytes().await;
    retire_all(fixture).await;
    let record = exactly_one(fixture, before, &id, "failed upstream").await;
    assert!(
        !matches!(record.outcome.unit_end, Outcome::Completed),
        "a failed unit's record says it failed: {:?}",
        record.outcome.unit_end
    );
}

/// A client that drops its stream mid-answer: one Aborted(ClientGone) record, no duplicate.
async fn client_gone(fixture: &NativeFixture, addr: std::net::SocketAddr, key: &str) {
    let before = chain(fixture).len();
    let mut response = chat(addr, key, true)
        .send()
        .await
        .expect("the stream opens");
    assert_eq!(response.status(), 200);
    let id = request_id(&response);
    response
        .chunk()
        .await
        .expect("the first event reads")
        .expect("the stream carries its first event");
    drop(response);
    retire_all(fixture).await;
    let record = exactly_one(fixture, before, &id, "client gone").await;
    assert_eq!(
        record.outcome.unit_end,
        Outcome::Aborted(Abort::Kernel {
            reason: ReasonCode::ClientGone
        })
    );
}

/// Pulses over a node whose entries were retired (claimed by the unit's own end, then removed)
/// find nothing of theirs: they retire nothing and seal no second record.
async fn pulses_after_retirement(fixture: &NativeFixture) {
    let before = chain(fixture).len();
    let mut cursor = None;
    for _ in 0..PULSES {
        assert_eq!(
            fixture.node.drive_native(&mut cursor).await,
            0,
            "a pulse retired an entry that was already gone"
        );
    }
    assert_eq!(
        chain(fixture).len(),
        before,
        "a pulse sealed a second record for a retired unit"
    );
}

/// The journal refuses every stage: a completed unit stays installed with its custody, seals no
/// record and is never retired, however often it is pulsed.
async fn refused_terminal_stage(fixture: &NativeFixture, addr: std::net::SocketAddr, key: &str) {
    let before = chain(fixture).len();
    fixture
        .book
        .runtime_journal
        .stop_staging()
        .expect("the journal stops accepting stages");
    let response = chat(addr, key, false)
        .send()
        .await
        .expect("the unit is answered");
    let _ = response.bytes().await;
    let mut cursor = None;
    for _ in 0..PULSES {
        assert_eq!(
            fixture.node.drive_native(&mut cursor).await,
            0,
            "a unit whose terminal stage was refused was retired as success"
        );
    }
    assert_eq!(
        fixture.node.native_pending(),
        1,
        "the refused unit stays installed with its custody"
    );
    assert_eq!(
        chain(fixture).len(),
        before,
        "a refused terminal stage sealed a record"
    );
}

// A multi-thread runtime, as `main` boots on: the `{file:}` signing key is resolved by a
// synchronous reader that hands the resolve to the boot's runtime and waits for it
// (`BootSecrets::resolve_blocking`), which a current-thread runtime could never run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seals_exactly_one_record() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let mode = Arc::new(std::sync::Mutex::new(Upstream::Answer));
    let (url, upstream_task) = upstream(Arc::clone(&mode)).await;
    let card = RateCard {
        // A present card prices every class the plane declares: the rest explicitly free.
        lanes: busbar_contract::json::json!({ MODEL: { "units": the_rest_free(busbar_contract::json::json!({
            "input": 1, "output": 1, "cache_read": 0, "cache_write": 1
        })) } }),
        per_request_fee: PER_REQUEST_FEE,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let key = fixture.mint("p084", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        served(&fixture, addr, &key).await;
        *mode.lock().unwrap() = Upstream::Fail;
        failed_upstream(&fixture, addr, &key).await;
        *mode.lock().unwrap() = Upstream::Hold;
        client_gone(&fixture, addr, &key).await;
        pulses_after_retirement(&fixture).await;
        *mode.lock().unwrap() = Upstream::Answer;
        refused_terminal_stage(&fixture, addr, &key).await;

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(std::time::Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
    upstream_task.abort();
}
