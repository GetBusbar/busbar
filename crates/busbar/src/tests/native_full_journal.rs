// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, LEDGER F-8 (PROOF-107): a full journal is answered, never a silent close. With the node's
//! journal custody buffer at its boot budget (65,536 records, `root/boot.rs`), a billable request on
//! the root data listener is answered 503 `durability_unavailable` with the journal's own reason,
//! the episode is logged with ONE warning however many requests it refuses, nothing reaches the
//! upstream, and the caller's connection stays open: the next request on the same socket is
//! answered, and once the journal drains the same connection is served again.
//!
//! Driven end to end on the shared native-listener fixture (`native_listener_fixture.rs`): a real
//! socket, the application Store and its money book, the node the listener posts to, and the
//! linked LLM plane serving one model on a loopback upstream.
//!
//! The buffer drains only through the journal's driver, which the node's process pulse runs once
//! every `FLUSH_INTERVAL` (the core flusher stages nothing while the journal refuses staging). The
//! test fills the buffer right after a pulse drained it, so the refused exchanges run before the
//! next pulse; it then proves that no record left the buffer while they ran (the journal was full
//! for every one of them), rather than assuming it.

use super::*;

use crate::native_listener_fixture::{with_native_fixture, Deployment, NativeFixture, RateCard};
use busbar_kernel::persistence::journal::runtime::{RuntimeError, RuntimeJournal};
use busbar_kernel_wal::{Entry, RecordClass};
use http_body_util::BodyExt;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The model the fixture's plane serves, keyed in the stated card.
const MODEL: &str = "fixture-model";
/// The deployment's one pool, the anonymous caller's whole grant: the model a call names.
const POOL: &str = "fixture";
/// The boot's journal custody budget in records (`root/boot.rs`, `BufferBudget { records }`).
const BOOT_JOURNAL_RECORDS: usize = 65_536;
/// The journal's reason for a full custody buffer, which the refusal carries as its text.
const FULL: &str = "native journal custody buffer is full";
/// The one warning that opens a refusal episode (`plane_node/money_gate.rs`).
const EPISODE_WARNING: &str =
    "billable requests are refused with 503 durability_unavailable: the journal cannot record money";

/// Everything the process logs, kept for the episode-warning count.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        // The child's stderr reaches the runner's output even when the child is timed out.
        std::io::stderr().write_all(bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }
}

/// A loopback OpenAI chat upstream that answers every call and counts the POSTs it was sent.
fn upstream(posts: Arc<AtomicUsize>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!("http://{}", listener.local_addr().expect("its address"));
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let posts = Arc::clone(&posts);
            std::thread::spawn(move || {
                let Some((head, _)) = crate::test_common::upstream::read_request(&mut conn) else {
                    return;
                };
                if head.starts_with("POST ") {
                    posts.fetch_add(1, Ordering::SeqCst);
                }
                let answer = serde_json::json!({
                    "id": "chatcmpl-p107",
                    "object": "chat.completion",
                    "created": 1,
                    "model": MODEL,
                    "choices": [{"index": 0, "finish_reason": "stop",
                        "message": {"role": "assistant", "content": "pong"}}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
                });
                crate::test_common::upstream::respond(&mut conn, 200, &answer);
            });
        }
    });
    url
}

/// The fixture's plane deployment (`native_listener_fixture.rs` `plane_deployment`): one instance
/// of the linked LLM plane (OpenAI dialect) serving [`MODEL`] from the loopback `upstream`, the
/// pool [`POOL`], and the anonymous caller granted exactly that pool. Priced per token, every
/// other class an explicit 0, no flat fee: a call on it is a billable unit.
fn deployment(upstream: &str) -> Deployment {
    Deployment {
        card: RateCard {
            lanes: serde_json::json!({ MODEL: {
                "units": {
                    "input": 2000, "output": 8000, "cache_read": 0, "cache_write": 2000,
                    "search_units": 0, "classifications": 0, "web_fetch_requests": 0,
                    "unitemized_tokens": 0, "images": 0, "audio_ms": 0,
                    "guardrail_automated_reasoning_policies": 0,
                    "guardrail_automated_reasoning_policy_units": 0,
                    "guardrail_content_policy_image_units": 0, "guardrail_content_policy_units": 0,
                    "guardrail_contextual_grounding_policy_units": 0,
                    "guardrail_sensitive_information_policy_free_units": 0,
                    "guardrail_sensitive_information_policy_units": 0,
                    "guardrail_topic_policy_units": 0, "guardrail_word_policy_units": 0,
                },
            } }),
            per_request_fee: 0,
        },
        sections: format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ \
             allowed_pools: [{POOL}] }}\nproviders:\n  upstream:\n    api_key: none\n{term}:\n  \
             models:\n    {MODEL}:\n      provider: upstream\n  insecure_transport: {{ accept: \
             plaintext, reason: \"loopback scripted upstream\" }}\n  {POOL}:\n    members:\n      \
             - {{ model: {MODEL} }}\n",
            term = busbar_contract::section::RESERVED_POOLS_KEY,
        ),
        catalog: format!(
            "upstream:\n  protocol: openai\n  base_url: {upstream:?}\n  error_map: {{}}\n"
        ),
    }
}

/// ONE caller connection to the listener: every request of the test rides this same socket, so an
/// answer read after a refusal proves the refusal did not close it.
struct Caller {
    send: hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>,
    connection: tokio::task::JoinHandle<Result<(), hyper::Error>>,
    host: String,
}

impl Caller {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the native listener");
        let (send, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .expect("open the HTTP/1.1 connection");
        Self {
            send,
            connection: tokio::spawn(connection),
            host: addr.to_string(),
        }
    }

    /// One exchange on the connection: status and whole body.
    async fn exchange(
        &mut self,
        request: hyper::Request<http_body_util::Full<bytes::Bytes>>,
    ) -> (u16, String) {
        tokio::time::timeout(Duration::from_secs(10), self.send.ready())
            .await
            .expect("the connection is ready for the next request in time")
            .expect("the listener kept the connection open");
        let response =
            tokio::time::timeout(Duration::from_secs(10), self.send.send_request(request))
                .await
                .expect("the request is answered in time")
                .expect("the listener answered on the same connection instead of closing it");
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("the whole answer reads")
            .to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// A billable chat call for the fixture's model.
    async fn chat(&mut self) -> (u16, String) {
        let body = serde_json::json!({
            "model": POOL,
            "messages": [{"role": "user", "content": "ping"}],
        })
        .to_string();
        let request = hyper::Request::post("/v1/chat/completions")
            .header(hyper::header::HOST, &self.host)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(body)))
            .expect("the chat request builds");
        self.exchange(request).await
    }

    /// The public liveness probe.
    async fn livez(&mut self) -> (u16, String) {
        let request = hyper::Request::get(busbar_kernel::auth::LIVEZ_PATH)
            .header(hyper::header::HOST, &self.host)
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .expect("the probe builds");
        self.exchange(request).await
    }
}

/// Stage filler records until the journal's custody buffer refuses one for its budget; returns how
/// many records the buffer then holds. Synchronous: no task of this runtime runs meanwhile.
/// A progress line on the child's stderr: where the exercise is and what the journal holds.
fn step(name: &str, journal: &RuntimeJournal) {
    eprintln!(
        "P107 step: {name}: {} records held",
        journal.pending_records()
    );
}

fn fill(journal: &RuntimeJournal) -> usize {
    let mut index: u32 = 0;
    loop {
        match journal.stage_run(&[Entry::new(RecordClass::Load, index.to_le_bytes().to_vec())]) {
            Ok(_) => index = index.wrapping_add(1),
            Err(RuntimeError::Budget) => return journal.pending_records(),
            Err(error) => panic!("a filler record was refused for another cause: {error:?}"),
        }
    }
}

/// Wait until the process pulse has drained the journal's buffer completely.
async fn drained(journal: &RuntimeJournal) {
    let empty = tokio::time::timeout(Duration::from_secs(20), async {
        while journal.pending_records() != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(
        empty.is_ok(),
        "the process pulse drains the journal: {} records still held",
        journal.pending_records()
    );
}

/// Wait until no native unit is installed on the node.
async fn retired(fixture: &NativeFixture) {
    let gone = tokio::time::timeout(Duration::from_secs(20), async {
        while fixture.node.native_pending() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        gone.is_ok(),
        "every unit retires once the journal drains: {} installed",
        fixture.node.native_pending()
    );
}

#[tokio::test]
async fn a_full_journal_answers_durability_unavailable_and_keeps_the_connection_open() {
    let log = Log::default();
    let writer = log.clone();
    let _ = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .try_init();
    let posts = Arc::new(AtomicUsize::new(0));
    let url = upstream(Arc::clone(&posts));
    with_native_fixture(deployment(&url), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let mut caller = Caller::connect(addr).await;
        let journal = fixture.book.runtime_journal();

        // A first fill marks the process pulse: once it has drained the buffer, the next pulse is
        // a whole FLUSH_INTERVAL away.
        step("connected", &journal);
        let first = fill(&journal);
        step("filled", &journal);
        assert_eq!(
            first, BOOT_JOURNAL_RECORDS,
            "the journal holds its boot budget of records"
        );
        drained(&journal).await;

        let full = fill(&journal);
        step("drained and filled again", &journal);
        assert_eq!(full, BOOT_JOURNAL_RECORDS, "the journal is full again");
        assert_eq!(journal.refuses_money().as_deref(), Some(FULL));
        let refused_before = fixture.node.money_refusals();
        let warned_before = log.text().matches(EPISODE_WARNING).count();

        let (status, body) = caller.chat().await;
        assert_eq!(
            status, 503,
            "a full journal answers durability unavailable: {body}"
        );
        assert!(
            body.contains(FULL),
            "the answer carries the journal's own reason: {body}"
        );
        let (status, body) = caller.chat().await;
        assert_eq!(
            status, 503,
            "the same connection is answered again, and refused again: {body}"
        );
        assert!(body.contains(FULL), "{body}");
        let (status, body) = caller.livez().await;
        step("probed", &journal);
        assert_eq!(
            (status, body.as_str()),
            (200, "ok"),
            "the connection stays open for the next request"
        );
        assert_eq!(
            journal.pending_records(),
            full,
            "no record left the buffer while the requests ran: the journal was full for each"
        );
        assert_eq!(
            fixture.node.money_refusals() - refused_before,
            2,
            "both billable requests were refused at the money gate"
        );
        assert_eq!(
            log.text().matches(EPISODE_WARNING).count() - warned_before,
            1,
            "one warning for the episode, not one per request: {}",
            log.text()
        );
        assert_eq!(
            posts.load(Ordering::SeqCst),
            0,
            "a refused request reaches no upstream"
        );

        // The pulse drains the journal: the episode ends and the same connection is served.
        step("refusals asserted", &journal);
        drained(&journal).await;
        assert!(journal.refuses_money().is_none());
        step("drained", &journal);
        let (status, body) = caller.chat().await;
        assert_eq!(
            status, 200,
            "the drained journal records money again, on the same connection: {body}"
        );
        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "the served call reached the upstream once"
        );
        retired(&fixture).await;
        step("retired", &journal);

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
        step("listener stopped", &journal);
        drop(caller.send);
        let _ = tokio::time::timeout(Duration::from_secs(5), caller.connection)
            .await
            .expect("the caller's connection ends once the listener has stopped");
        step("caller closed", &journal);
    })
    .await;
}
