// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLG-WEB-llm (the models plane serves AG-UI 1.0 and the Vercel AI SDK UI Message Stream as caller
//! protocols; busbar-plane-llm docs/protocols.md "AG-UI 1.0 and Vercel UI Message Stream"), end to end
//! on the real binary: a caller key POSTs to `/v1/ag-ui/{pool}` and `/v1/ui-message-stream/{pool}` on a
//! node whose pool member speaks OpenAI chat. Each call reaches the provider once and is answered as
//! its own protocol's event stream: an AG-UI run (`RUN_STARTED` echoing the thread, the model's text,
//! `RUN_FINISHED` echoing the run) and a UI Message Stream v1 (`start`, the text delta, `finish`, then
//! `[DONE]`); both calls are billed to the key.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::e2e_support;

use std::time::Instant;

use std::io::Write as _;
use std::sync::{Arc, Mutex};

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Reply, WAIT};

/// The OpenAI member's streamed answer: the text `ok`, a stop, the usage chunk, `[DONE]`.
const CHUNKS: [&str; 4] = [
    r#"{"id":"cx-ui","object":"chat.completion.chunk","created":1,"model":"test-model","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":null}]}"#,
    r#"{"id":"cx-ui","object":"chat.completion.chunk","created":1,"model":"test-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
    r#"{"id":"cx-ui","object":"chat.completion.chunk","created":1,"model":"test-model","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#,
    "[DONE]",
];

/// A loopback OpenAI member that answers every request with [`CHUNKS`] as an SSE stream; its port
/// and the count of requests it served.
fn streaming_member() -> (u16, Arc<Mutex<usize>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the member");
    let port = listener.local_addr().expect("its address").port();
    let served: Arc<Mutex<usize>> = Arc::default();
    let count = Arc::clone(&served);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let count = Arc::clone(&count);
            std::thread::spawn(move || {
                let mut conn = conn;
                if crate::common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                *count.lock().expect("the count") += 1;
                let events: String = CHUNKS
                    .iter()
                    .map(|chunk| format!("data: {chunk}\n\n"))
                    .collect();
                let _ = conn.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{events}",
                        events.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    (port, served)
}

/// The `data:` payloads of an SSE answer, in order, `[DONE]` kept as its text.
fn events(reply: &Reply) -> Vec<String> {
    reply
        .text()
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(|data| data.trim().to_owned())
        .collect()
}

fn parsed(event: &str) -> Value {
    busbar_contract::json::parse_value(event.as_bytes())
        .unwrap_or_else(|e| panic!("an event is JSON ({e:?}): {event}"))
}

#[test]
fn ag_ui_and_ui_message_stream_callers_are_served_through_the_pool_and_billed() {
    let (member, served) = streaming_member();
    let node = Deployment::new("caller-only-protocols")
        .keyless_provider("mock", "openai", &format!("http://127.0.0.1:{member}"))
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             e2e:\n    members:\n      - { model: test-model }\n",
        )
        .boot();
    let key = node.mint(&json!({ "name": "caller-only-protocols", "allowed_pools": ["*"] }));
    let authorization = bearer(&key.token);
    let call = |path: &str, body: Value| {
        send(
            node.data,
            "POST",
            path,
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            body.to_string().as_bytes(),
        )
    };

    // AG-UI 1.0: a RunAgentInput; the answer is the run's event stream.
    let ag_ui = call(
        "/v1/ag-ui/e2e",
        json!({ "threadId": "t", "runId": "r",
                "messages": [{ "id": "u", "role": "user", "content": "hi" }] }),
    );
    assert_eq!(
        ag_ui.status,
        200,
        "the AG-UI run is served: {}",
        ag_ui.text()
    );
    assert!(
        ag_ui
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/event-stream")),
        "an AG-UI run streams SSE: {:?}",
        ag_ui.headers
    );
    let run: Vec<Value> = events(&ag_ui).iter().map(|e| parsed(e)).collect();
    assert_eq!(
        run.first().and_then(|e| e["type"].as_str()),
        Some("RUN_STARTED"),
        "{run:?}"
    );
    assert_eq!(run[0]["threadId"].as_str(), Some("t"), "{run:?}");
    let last = run.last().expect("events");
    assert_eq!(last["type"].as_str(), Some("RUN_FINISHED"), "{run:?}");
    assert_eq!(last["runId"].as_str(), Some("r"), "{run:?}");
    assert!(
        run.iter()
            .any(|e| e["type"].as_str() == Some("TEXT_MESSAGE_CONTENT")
                && e["delta"].as_str() == Some("ok")),
        "the model's text is a TEXT_MESSAGE_CONTENT event: {run:?}"
    );

    // Vercel AI SDK UI Message Stream v1: messages[].parts; the answer is the v1 stream.
    let ui = call(
        "/v1/ui-message-stream/e2e",
        json!({ "id": "chat", "messages": [{ "id": "u", "role": "user",
                "parts": [{ "type": "text", "text": "hi" }] }] }),
    );
    assert_eq!(
        ui.status,
        200,
        "the UI Message Stream is served: {}",
        ui.text()
    );
    assert_eq!(
        ui.header("x-vercel-ai-ui-message-stream"),
        Some("v1"),
        "the UI Message Stream states its version: {:?}",
        ui.headers
    );
    let stream = events(&ui);
    assert_eq!(
        stream.last().map(String::as_str),
        Some("[DONE]"),
        "the stream ends [DONE]: {stream:?}"
    );
    let parts: Vec<Value> = stream[..stream.len() - 1]
        .iter()
        .map(|e| parsed(e))
        .collect();
    assert_eq!(
        parts.first().and_then(|e| e["type"].as_str()),
        Some("start"),
        "{parts:?}"
    );
    assert_eq!(
        parts.last().and_then(|e| e["type"].as_str()),
        Some("finish"),
        "{parts:?}"
    );
    assert!(
        parts
            .iter()
            .any(|e| e["type"].as_str() == Some("text-delta") && e["delta"].as_str() == Some("ok")),
        "the model's text is a text-delta part: {parts:?}"
    );

    // Each call reached the pool's member once, and both are billed to the key.
    assert_eq!(
        *served.lock().expect("the count"),
        2,
        "each caller protocol reached the OpenAI member once"
    );
    let deadline = Instant::now() + WAIT;
    loop {
        let usage = node.operator("GET", &format!("/api/v1/admin/keys/{}/usage", key.id), None);
        assert_eq!(usage.status, 200, "the key's usage read: {}", usage.text());
        if usage.json()["requests"].as_u64() == Some(2) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "both caller-protocol calls are billed to the key: {}",
            usage.text()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
