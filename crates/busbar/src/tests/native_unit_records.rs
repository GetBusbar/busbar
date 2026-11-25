// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, LEDGER M-7 (PROOF-084): every native unit the node answers, served or refused, seals
//! exactly one audit record on the one chain, through `NodeEndPost`, and only once its terminal
//! stage is accepted. Driven end to end on the shared native-listener fixture
//! (`native_listener_fixture.rs`): a real socket, the application Store, its money book, the
//! node the listener posts to, and the linked LLM plane serving one model on a loopback upstream.
//!
//! The record halves PROOF-091 / OWED-095 (P095-23) route here, one case each, in this order on
//! one fixture (the upstream failure after the stream cases; the journal-refusal case is last:
//! `stop_staging` cannot be undone):
//!
//! | case | OWED-095 | cut-root/TESTS.tsv |
//! |---|---|---|
//! | [`served`]: one Completed record, keyed by the answer's `x-request-id`, whose usage is its ledger line and whose fee count is the fee charged | P:12 | 436/445 |
//! | [`client_gone`]: a dropped stream over a silent far end seals one Aborted(ClientGone) record, no duplicate, and retires | P:9 | 405 |
//! | [`failed_upstream`]: one record stating the error answered, the unit retired | P:13, P:15 | 437/446, 439 |
//! | [`pulses_after_retirement`]: a pulse that finds the entry gone or replaced retires nothing, seals nothing | P:11 | 435 |
//! | [`refused_terminal_stage`]: a completed unit whose stage is refused stays installed, no record, not retired | P:22, P:28 | 448, 462 |
//!
//! Every case runs and the test fails once, naming every finding: a case that breaks does not
//! hide the ones after it.

use super::*;

use crate::native_listener_fixture::{
    the_rest_free, with_native_fixture_serving, NativeFixture, RateCard, SECOND_SERVING_POOL,
    SERVING_POOL,
};
use crate::root::units_admin::{AuditView, NodeAudit};
use busbar_contract::caps::{Abort, Outcome, ReasonCode};
use busbar_kernel_audit::AuditRecord;

/// The model the fixture's plane serves, keyed in the stated card.
const MODEL: &str = "fixture-model";
/// The flat fee the card states (cents per request): the record of every billed unit counts it.
const PER_REQUEST_FEE: i64 = 1;
/// The plane's flat-fee class: the fee is charged at admission, never ledgered as usage.
const FEE_CLASS: &str = "per_request";
/// How many bounded pulses a unit is given to retire before the test calls it stuck.
const PULSES: usize = 200;

/// What the cases found wrong, in the order found.
#[derive(Default)]
struct Findings(std::sync::Mutex<Vec<String>>);

impl Findings {
    /// Keeps `finding` when `holds` is false; says whether it held.
    fn check(&self, holds: bool, finding: impl FnOnce() -> String) -> bool {
        if !holds {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(finding());
        }
        holds
    }

    fn all(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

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

/// Pulse the node until no native unit is installed and its terminal book is empty, bounded at
/// 10 s; a unit that never retires is a finding. The served seats' own ticks pulse it too.
async fn retire_all(fixture: &NativeFixture, findings: &Findings, case: &str) -> bool {
    let mut cursor = None;
    for _ in 0..PULSES {
        if fixture.node.native_pending() == 0 && fixture.node.terminal_pending() == 0 {
            return true;
        }
        fixture.node.drive_native(&mut cursor).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    findings.check(false, || {
        format!(
            "{case}: the units never retired in {PULSES} pulses: {} installed, {} in the terminal book",
            fixture.node.native_pending(),
            fixture.node.terminal_pending()
        )
    })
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

/// The one record sealed for `request_id`, found unique and the next link of the chain; None
/// (with the finding kept) otherwise.
async fn exactly_one(
    fixture: &NativeFixture,
    findings: &Findings,
    before: usize,
    request_id: &str,
    case: &str,
) -> Option<AuditRecord> {
    let records = chain_after(fixture, before).await;
    let grown = records.len().saturating_sub(before);
    findings.check(grown == 1, || {
        format!("{case}: the unit sealed {grown} records on the chain; one per unit")
    });
    let mine = sealed_for(fixture, &records, request_id);
    if !findings.check(mine.len() == 1, || {
        format!("{case}: {} records name unit {request_id}", mine.len())
    }) {
        return None;
    }
    let record = mine[0].clone();
    findings.check(
        records
            .get(before)
            .is_some_and(|next| next.seq == record.seq),
        || format!("{case}: the unit's record is not the next link of the one chain"),
    );
    Some(record)
}

/// A chat request on `key` for the fixture's model; `stream` asks for SSE.
fn chat(
    addr: std::net::SocketAddr,
    key: &str,
    pool: &str,
    stream: bool,
) -> reqwest::RequestBuilder {
    reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(key)
        .json(&busbar_contract::json::json!({
            "model": pool,
            "stream": stream,
            "messages": [{"role": "user", "content": "ping"}],
        }))
}

fn request_id(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// How the loopback upstream answers the next request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Upstream {
    /// A whole chat completion with usage.
    Answer,
    /// An SSE head and one event, then held open (silent) until the gateway lets it go.
    Hold,
    /// An OpenAI-shaped 500.
    Fail,
    /// An SSE head and one event, then the rest of the stream (its usage and END) once `gate`
    /// is notified: a unit admitted while the journal still stages, ended after it stopped.
    Gate,
    /// Repeated cumulative snapshots, held before the final cumulative snapshot and EOF.
    Cumulative,
}

/// A loopback OpenAI-shaped upstream answering per the shared mode. `released` counts the held
/// connections the gateway let go.
async fn upstream(
    mode: Arc<std::sync::Mutex<Upstream>>,
    released: Arc<std::sync::atomic::AtomicUsize>,
    gate: Arc<tokio::sync::Notify>,
) -> (String, tokio::task::JoinHandle<()>) {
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
            let released = Arc::clone(&released);
            let gate = Arc::clone(&gate);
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
                    Upstream::Cumulative => {
                        let event = |input, output| {
                            format!(
                                "data: {{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\
                                 \"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"pong\"}}}}],\
                                 \"usage\":{{\"prompt_tokens\":{input},\"completion_tokens\":{output},\
                                 \"total_tokens\":{}}}}}\n\n",
                                input + output
                            )
                        };
                        let first = event(3, 2).repeat(2);
                        conn.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                                 transfer-encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n",
                                first.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .expect("write repeated intermediate snapshots");
                        gate.notified().await;
                        let last = format!("{}data: [DONE]\n\n", event(7, 3).repeat(2));
                        conn.write_all(
                            format!("{:x}\r\n{last}\r\n0\r\n\r\n", last.len()).as_bytes(),
                        )
                        .await
                        .expect("write repeated final snapshots and end the session");
                    }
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
                        // Silent until the gateway lets this exchange go after its client went.
                        let mut rest = [0u8; 64];
                        while conn.read(&mut rest).await.unwrap_or(0) != 0 {}
                        released.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    }
                    Upstream::Gate => {
                        let first = "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\
                                     \"choices\":[{\"index\":0,\"delta\":{\"content\":\"po\"}}]}\n\n";
                        let _ = conn
                            .write_all(
                                format!(
                                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                                     transfer-encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n",
                                    first.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                        gate.notified().await;
                        let last = "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\
                                    \"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\
                                    \"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n\
                                    data: [DONE]\n\n";
                        let _ = conn
                            .write_all(
                                format!("{:x}\r\n{last}\r\n0\r\n\r\n", last.len()).as_bytes(),
                            )
                            .await;
                    }
                    Upstream::Fail => {
                        // An OpenAI-shaped transient server error. Below the trip it still
                        // benches the pool's one member for its cooldown (an LLM pool's
                        // sub-threshold bench, docs/circuit-breaker.md): no case after it in the
                        // same fixture is served by the lane.
                        let body = r#"{"error":{"message":"upstream failed","type":"server_error","param":null,"code":null}}"#;
                        let _ = conn
                            .write_all(
                                format!(
                                    "HTTP/1.1 500 Internal Server Error\r\ncontent-type: \
                                     application/json\r\ncontent-length: {}\r\nconnection: \
                                     close\r\n\r\n{body}",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                }
            });
        }
    });
    (url, task)
}

/// A served unit: one Completed record keyed by its answer's id, whose usage is exactly what the
/// ledger keeps for it (the reported token counts, the fee class never a usage line) and whose
/// fee count is the one request fee the card charged.
async fn served(
    fixture: &NativeFixture,
    findings: &Findings,
    addr: std::net::SocketAddr,
    key: &str,
) {
    let before = chain(fixture).len();
    let response = chat(addr, key, SERVING_POOL, false)
        .send()
        .await
        .expect("the unit is answered");
    let status = response.status();
    let id = request_id(&response);
    let body = response.bytes().await.unwrap_or_default();
    if !findings.check(status == 200, || {
        format!(
            "served: the plane serves the pool: {status}: {}",
            String::from_utf8_lossy(&body)
        )
    }) {
        return;
    }
    let Some(id) = id else {
        findings.check(false, || "served: the answer names its unit".to_owned());
        return;
    };
    retire_all(fixture, findings, "served").await;
    let Some(record) = exactly_one(fixture, findings, before, &id, "served").await else {
        return;
    };
    findings.check(record.outcome.unit_end == Outcome::Completed, || {
        format!("served: unit_end {:?}", record.outcome.unit_end)
    });
    for (class, reported) in [("input", 3u64), ("output", 2u64)] {
        let line = record
            .usage
            .lines
            .iter()
            .find(|line| line.class.as_str() == class);
        findings.check(
            line.is_some_and(|line| {
                line.quantity == busbar_contract::Count::from(reported) && !line.estimated
            }),
            || {
                format!(
                    "served: the record carries the reported {class} count {reported}: {:?}",
                    record.usage
                )
            },
        );
    }
    findings.check(
        !record
            .usage
            .lines
            .iter()
            .any(|line| line.class.as_str() == FEE_CLASS),
        || {
            format!(
                "served: the fee class is a usage line the ledger never keeps: {:?}",
                record.usage
            )
        },
    );
    findings.check(record.usage.fee_count == 1, || {
        format!(
            "served: the record counts {} request fees; the card charged one ({PER_REQUEST_FEE} per request)",
            record.usage.fee_count
        )
    });
    findings.check(record.usage.rate_card_version.is_some(), || {
        "served: the record names the card in force".to_owned()
    });
}

/// A client that drops its stream mid-answer while the far end is silent: the gateway lets the
/// far end go, the unit seals one Aborted(ClientGone) record, no duplicate, and retires.
async fn client_gone(
    fixture: &NativeFixture,
    findings: &Findings,
    addr: std::net::SocketAddr,
    key: &str,
    released: &std::sync::atomic::AtomicUsize,
) {
    let before = chain(fixture).len();
    let mut response = chat(addr, key, SERVING_POOL, true)
        .send()
        .await
        .expect("the stream opens");
    if response.status() != 200 {
        let status = response.status();
        let body = response.bytes().await.unwrap_or_default();
        findings.check(false, || {
            format!(
                "client gone: the stream is served: {status}: {}",
                String::from_utf8_lossy(&body)
            )
        });
        return;
    }
    let Some(id) = request_id(&response) else {
        findings.check(false, || {
            "client gone: the answer names its unit".to_owned()
        });
        return;
    };
    let first = response.chunk().await;
    if !findings.check(matches!(first, Ok(Some(_))), || {
        format!("client gone: the stream carries its first event: {first:?}")
    }) {
        return;
    }
    drop(response);
    retire_all(fixture, findings, "client gone").await;
    findings.check(
        released.load(std::sync::atomic::Ordering::Acquire) == 1,
        || "client gone: the silent far end was never let go".to_owned(),
    );
    let Some(record) = exactly_one(fixture, findings, before, &id, "client gone").await else {
        return;
    };
    findings.check(
        record.outcome.unit_end
            == Outcome::Aborted(Abort::Kernel {
                reason: ReasonCode::ClientGone,
            }),
        || format!("client gone: unit_end {:?}", record.outcome.unit_end),
    );
}

/// An upstream failure: the unit still seals exactly one record, which states the error the
/// caller was answered (`unit.status`), and retires. A relayed far-end answer is `Completed` in
/// the record model (`NativeNodeHandle::delivered`: the walk ran and the delivery completed; no
/// reason code names a far end's own error), so the failure is judged by the status it sealed.
async fn failed_upstream(
    fixture: &NativeFixture,
    findings: &Findings,
    addr: std::net::SocketAddr,
    key: &str,
) {
    let before = chain(fixture).len();
    let response = chat(addr, key, SERVING_POOL, false)
        .send()
        .await
        .expect("the unit is answered");
    let status = response.status().as_u16();
    let id = request_id(&response);
    let _ = response.bytes().await;
    findings.check(!(200..=299).contains(&status), || {
        format!("failed upstream: a failed upstream is served as success ({status})")
    });
    let Some(id) = id else {
        findings.check(false, || {
            "failed upstream: the answer names its unit".to_owned()
        });
        return;
    };
    retire_all(fixture, findings, "failed upstream").await;
    let Some(record) = exactly_one(fixture, findings, before, &id, "failed upstream").await else {
        return;
    };
    findings.check(record.unit.status == status, || {
        format!(
            "failed upstream: the record states status {} for an answer of {status} ({:?})",
            record.unit.status, record.outcome.unit_end
        )
    });
}

/// Pulses over a node whose entries were retired (claimed by the unit's own end, then removed)
/// find nothing of theirs: they retire nothing and seal no second record.
async fn pulses_after_retirement(fixture: &NativeFixture, findings: &Findings) {
    let before = chain(fixture).len();
    let mut cursor = None;
    let mut retired = 0;
    for _ in 0..PULSES {
        retired += fixture.node.drive_native(&mut cursor).await;
    }
    findings.check(retired == 0, || {
        format!("pulses after retirement: {retired} pulses retired an entry already gone")
    });
    let after = chain(fixture).len();
    findings.check(after == before, || {
        format!(
            "pulses after retirement: pulses sealed {} records for retired units",
            after - before
        )
    });
}

/// The journal refuses every stage after the unit was admitted (money refuses a unit that would
/// open on a closed journal, so the stage is stopped while the unit streams): the unit completes,
/// stays installed with its custody, seals no record and is never retired, however often it is
/// pulsed. It runs on the second pool: the failed upstream before it benched the first pool's only
/// lane for 15 s (one sub-threshold transient; `docs/circuit-breaker.md`, "On the LLM plane ... the
/// sub-threshold cooldown is unchanged"), and the breaker keeps one cell per pool and lane, so this
/// case is served and not refused.
async fn refused_terminal_stage(
    fixture: &NativeFixture,
    findings: &Findings,
    addr: std::net::SocketAddr,
    key: &str,
    gate: &tokio::sync::Notify,
) {
    let before = chain(fixture).len();
    let installed = fixture.node.native_pending();
    let mut response = chat(addr, key, SECOND_SERVING_POOL, true)
        .send()
        .await
        .expect("the stream opens");
    let status = response.status();
    let first = response.chunk().await;
    findings.check(matches!(first, Ok(Some(_))), || {
        format!("refused stage: the stream carries its first event: {first:?}")
    });
    fixture
        .book
        .runtime_journal
        .stop_staging()
        .expect("the journal stops accepting stages");
    gate.notify_one();
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        body.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    findings.check(body.contains("[DONE]"), || {
        format!("refused stage: the unit streams to its end after its stage is refused: {body}")
    });
    findings.check(status == 200, || {
        format!(
            "refused stage: the unit is served to completion before its stage is refused: {status}: {}",
            body
        )
    });
    let mut cursor = None;
    let mut retired = 0;
    for _ in 0..PULSES {
        retired += fixture.node.drive_native(&mut cursor).await;
    }
    findings.check(retired == 0, || {
        format!("refused stage: a unit whose terminal stage was refused was retired ({retired})")
    });
    findings.check(fixture.node.native_pending() == installed + 1, || {
        format!(
            "refused stage: the refused unit stays installed with its custody ({} installed, {installed} before)",
            fixture.node.native_pending()
        )
    });
    let after = chain(fixture).len();
    findings.check(after == before, || {
        format!(
            "refused stage: a refused terminal stage sealed {} records",
            after - before
        )
    });
}

/// The cases one fixture runs. The refused terminal stage has a fixture of its own: the failed
/// upstream benches the pool's one member for its cooldown (docs/circuit-breaker.md: an LLM pool
/// benches below the trip), so a unit opened after it is refused 503 by the walk before it streams,
/// and the stage it should judge never runs. It is also the last case its journal can stage.
#[derive(Clone, Copy)]
enum Run {
    /// Served, client gone, failed upstream and the pulses after retirement, in that order.
    Ends,
    /// A unit whose terminal stage the journal refuses, on a lane nothing failed on.
    RefusedStage,
}

// A multi-thread runtime, as `main` boots on: the `{file:}` signing key is resolved by a
// synchronous reader that hands the resolve to the boot's runtime and waits for it
// (`BootSecrets::resolve_blocking`), which a current-thread runtime could never run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seals_exactly_one_record() {
    judge(Run::Ends).await;
}

/// P:23: a successful session seals its final cumulative counts once, releases custody, and
/// cannot be sealed again by a pulse. Neither repeated snapshot is an additional usage charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_session_seals_its_last_cumulative_counts_once() {
    let mode = Arc::new(std::sync::Mutex::new(Upstream::Cumulative));
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (url, upstream_task) = upstream(mode, released, Arc::clone(&gate)).await;
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": the_rest_free(busbar_contract::json::json!({
            "input": 1, "output": 1, "cache_read": 0, "cache_write": 1
        })) } }),
        per_request_fee: PER_REQUEST_FEE,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let audit = fixture.book.audit.as_ref().expect("the audit notary runs");
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !audit.boot_ready() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the boot audit line settles before the session");
        let key = fixture.mint("p110-s7", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = chain(&fixture).len();
        let mut response = chat(addr, &key, SERVING_POOL, true)
            .send()
            .await
            .expect("the session opens");
        assert_eq!(response.status(), 200);
        let id = request_id(&response).expect("the session names its unit");
        let first = response.chunk().await.expect("read the initial snapshots");
        assert!(first.is_some(), "the session delivers before it ends");
        assert_eq!(fixture.node.native_pending(), 1, "open session has custody");
        assert_eq!(chain(&fixture).len(), before, "open session is not sealed");
        gate.notify_one();
        let rest = tokio::time::timeout(std::time::Duration::from_secs(10), response.bytes())
            .await
            .expect("the session reaches EOF")
            .expect("the complete stream reads");
        assert!(String::from_utf8_lossy(&rest).contains("[DONE]"));
        let findings = Findings::default();
        assert!(retire_all(&fixture, &findings, "completed session").await);
        let record = exactly_one(&fixture, &findings, before, &id, "completed session")
            .await
            .expect("one sealed record names the completed session");
        assert_eq!(record.outcome.unit_end, Outcome::Completed);
        assert_eq!(record.unit.status, 200);
        assert_eq!(record.usage.lines.len(), 2, "only the two reported classes");
        for (class, count) in [("input", 7u64), ("output", 3u64)] {
            let line = record
                .usage
                .lines
                .iter()
                .find(|line| line.class.as_str() == class)
                .expect("the final snapshot has the reported class");
            assert_eq!(line.quantity, busbar_contract::Count::from(count));
            assert!(!line.estimated);
        }
        assert_eq!(record.usage.fee_count, 1);
        assert_eq!(fixture.node.native_pending(), 0, "native custody retires");
        assert_eq!(
            fixture.node.terminal_pending(),
            0,
            "terminal custody retires"
        );
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "money custody closes"
        );
        pulses_after_retirement(&fixture, &findings).await;
        assert_eq!(
            chain(&fixture).len(),
            before + 1,
            "pulses cannot duplicate the record"
        );
        assert!(findings.all().is_empty(), "{:?}", findings.all());
        shutdown_tx.send(()).expect("stop the listener");
        tokio::time::timeout(std::time::Duration::from_secs(10), serving)
            .await
            .expect("the listener stops")
            .expect("the listener task joins");
    })
    .await;
    upstream_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_terminal_stage_seals_nothing_and_keeps_its_custody() {
    judge(Run::RefusedStage).await;
}

/// One fixture serving the card over the loopback upstream runs `run`'s cases, then the listener
/// stops; any finding fails the test.
async fn judge(run: Run) {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let mode = Arc::new(std::sync::Mutex::new(Upstream::Answer));
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (url, upstream_task) =
        upstream(Arc::clone(&mode), Arc::clone(&released), Arc::clone(&gate)).await;
    let card = RateCard {
        // A present card prices every class the plane declares: the rest explicitly free.
        lanes: busbar_contract::json::json!({ MODEL: { "units": the_rest_free(busbar_contract::json::json!({
            "input": 1, "output": 1, "cache_read": 0, "cache_write": 1
        })) } }),
        per_request_fee: PER_REQUEST_FEE,
    };
    let findings = Arc::new(Findings::default());
    let found = Arc::clone(&findings);
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let findings = found;
        let key = fixture
            .mint("p084", &[SERVING_POOL, SECOND_SERVING_POOL])
            .await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        match run {
            Run::Ends => {
                served(&fixture, &findings, addr, &key).await;
                *mode.lock().unwrap() = Upstream::Hold;
                client_gone(&fixture, &findings, addr, &key, &released).await;
                *mode.lock().unwrap() = Upstream::Fail;
                failed_upstream(&fixture, &findings, addr, &key).await;
                pulses_after_retirement(&fixture, &findings).await;
            }
            Run::RefusedStage => {
                *mode.lock().unwrap() = Upstream::Gate;
                refused_terminal_stage(&fixture, &findings, addr, &key, &gate).await;
            }
        }
        // Named now: a teardown that fails after this still shows what the cases found.
        for finding in findings.all() {
            eprintln!("finding: {finding}");
        }

        shutdown_tx.send(()).expect("signal the listener to stop");
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(10), serving).await;
        let (joined, timed_out) = (matches!(stopped, Ok(Ok(_))), stopped.is_err());
        findings.check(joined, || {
            format!("the listener stops once shutdown fires (timed out: {timed_out})")
        });
    })
    .await;
    upstream_task.abort();
    let all = findings.all();
    assert!(
        all.is_empty(),
        "{} findings:\n{}",
        all.len(),
        all.join("\n")
    );
}

/// Q7 (2A-sec c2): under `advanced.wait_for_commit`, a data answer cut before its release froze (the
/// caller drops the stream after its first event, the far end silent) seals exactly ONE response
/// line (`RESPONSE_OP_CLASS`, `Node::response_line`), Failed and finishing in error, beside the
/// unit's own line, and no second response line: the response line no release took is sealed at
/// its response scope's end, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_wait_for_commit_a_cut_answer_seals_one_failed_response_line_and_its_unit_line() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let mode = Arc::new(std::sync::Mutex::new(Upstream::Hold));
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (url, upstream_task) = upstream(mode, Arc::clone(&released), gate).await;
    let port = url
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
        .expect("the loopback upstream's port");
    let mut deployment = crate::native_listener_fixture::plane_deployment(
        &crate::native_listener_fixture::ScriptedUpstream {
            port,
            posts: Arc::default(),
        },
    );
    deployment
        .sections
        .push_str("advanced:\n  wait_for_commit: true\n");
    crate::native_listener_fixture::with_native_fixture(deployment, |fixture| async move {
        let audit = fixture.book.audit.as_ref().expect("the audit notary runs");
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !audit.boot_ready() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the boot audit line settles before the request");
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = chain(&fixture).len();
        let mut response = reqwest::Client::new()
            .post(format!("http://{addr}/v1/chat/completions"))
            .json(&busbar_contract::json::json!({
                "model": crate::native_listener_fixture::POOL,
                "stream": true,
                "messages": [{"role": "user", "content": "ping"}],
            }))
            .send()
            .await
            .expect("the stream opens");
        assert_eq!(response.status(), 200, "the stream is served");
        let first = response.chunk().await;
        assert!(
            matches!(first, Ok(Some(_))),
            "the stream carries its first event: {first:?}"
        );
        // The caller goes before the answer completes: its release never freezes.
        drop(response);
        let findings = Findings::default();
        assert!(retire_all(&fixture, &findings, "wait_for_commit cut").await);
        let records = chain_after(&fixture, before).await;
        let grown: Vec<_> = records.iter().skip(before).collect();
        let response_lines: Vec<_> = grown
            .iter()
            .filter(|record| {
                record.what.op_class.as_str() == crate::root::plane_node::RESPONSE_OP_CLASS
            })
            .collect();
        assert_eq!(
            response_lines.len(),
            1,
            "exactly one response line for the cut answer: {grown:#?}"
        );
        let line = response_lines[0];
        assert!(
            matches!(line.outcome.unit_end, Outcome::Failed(..)),
            "the cut answer's response line is Failed, never Completed: {:?}",
            line.outcome.unit_end
        );
        assert_eq!(
            line.outcome.finish,
            busbar_kernel_audit::FinishClass::Error,
            "and finishes in error"
        );
        assert_eq!(
            grown.len(),
            2,
            "the response line and the unit's own line, nothing else: {grown:#?}"
        );
        assert!(
            grown.iter().any(|record| {
                record.what.op_class.as_str() != crate::root::plane_node::RESPONSE_OP_CLASS
                    && record.what.unit_key == line.what.unit_key
            }),
            "the unit's own line is sealed beside it: {grown:#?}"
        );
        assert!(findings.all().is_empty(), "{:?}", findings.all());
        shutdown_tx.send(()).expect("stop the listener");
        tokio::time::timeout(std::time::Duration::from_secs(10), serving)
            .await
            .expect("the listener stops")
            .expect("the listener task joins");
    })
    .await;
    upstream_task.abort();
}
