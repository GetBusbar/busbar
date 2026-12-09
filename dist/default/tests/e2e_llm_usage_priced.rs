// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY: a priced LLM call is metered under its model's lane at the rate card's exact price,
//! through the real binary, after the operator minted the calling key through the admin API: the
//! shape the Console drives against a live engine (its proof H3). The usage read must price every
//! call exactly; a call filed under no lane is a call the engine cannot bill.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::time::Instant;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{chat_answer, post_json, Deployment, Scripted, WAIT};

/// The model the calls name, the only lane the rate card prices.
const MODEL: &str = "proof-evidence-model";
/// The rate card's per-token prices, in micro-units per token (`units.input`, `units.output`).
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;
/// What the scripted upstream reports for every call.
const PROMPT_TOKENS: u64 = 7;
const COMPLETION_TOKENS: u64 = 3;
const CALLS: usize = 5;

/// The rate card the Console's live engine runs (kit `vm/live-engine.sh`): the model priced per
/// token, every declared class priced, no flat fee (keys of the `pools:` block).
fn rate_card() -> String {
    format!(
        "  rate_card:\n{}  fees: {{ per_request: 0 }}\n",
        rate_entry(MODEL, INPUT_UTOK, OUTPUT_UTOK)
    )
}

/// One `pools.rate_card:` entry: the model priced per token, every declared class at the figure
/// 1.5.5 billed it at (`common::llm_card`).
fn rate_entry(model: &str, input: u128, output: u128) -> String {
    common::llm_card::lane(model, input, output)
}

/// A decimal integer written as a JSON number or as a string.
fn exact(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

#[test]
fn priced_llm_calls_after_an_admin_key_mint_are_metered_under_the_model_lane_at_the_exact_price() {
    let upstream = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("usage-priced")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n{}",
            rate_card()
        ))
        .boot();

    // The operator's admin change, as the Console makes it before traffic: the key is minted,
    // granted every pool (key access is deny by default: a mint naming no grant reaches nothing).
    let key = node.mint(&json!({ "name": "usage-priced", "allowed_pools": ["*"] }));

    let chat =
        json!({ "model": MODEL, "messages": [{ "role": "user", "content": "ping" }] }).to_string();
    for call in 0..CALLS {
        // The operator's other admin steps run between the calls, on this llm deployment: a
        // group create after the second call and a config reload after the fourth. Neither may
        // be refused, and neither may change what a call is metered at.
        if call == 2 {
            let created = node.operator(
                "POST",
                "/api/v1/admin/groups",
                Some(&json!({ "name": "usage-team", "config": {} })),
            );
            assert!(
                created.status < 300,
                "the operator creates a group on an llm deployment: {} {}",
                created.status,
                created.text()
            );
        }
        if call == 4 {
            let reloaded = node.operator("POST", "/api/v1/admin/config/reload", None);
            assert!(
                reloaded.status < 300,
                "the operator reloads the config on an llm deployment: {} {}",
                reloaded.status,
                reloaded.text()
            );
        }
        let reply = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            chat.as_bytes(),
        );
        assert_eq!(
            reply.status,
            200,
            "priced call {call} is served: {}",
            reply.text()
        );
    }
    assert_eq!(
        upstream.posts("chat/completions"),
        CALLS,
        "every priced call reached the provider once"
    );

    let per_call =
        u128::from(PROMPT_TOKENS) * INPUT_UTOK + u128::from(COMPLETION_TOKENS) * OUTPUT_UTOK;
    let want = per_call * CALLS as u128;
    assert_eq!(want, 190_000, "the fixture's own arithmetic");

    // The engine files usage on its flush interval: wait until the key's row carries every call,
    // then compare every figure exactly, once. A refused read (409 unpriced) is never retried
    // past the wait: it is the fault.
    let deadline = Instant::now() + WAIT;
    let usage = loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(
            reply.status,
            200,
            "the usage read prices every served call: {}",
            reply.text()
        );
        let usage = reply.json();
        let filed = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()))
            .and_then(|row| exact(&row["requests"]));
        if filed == Some(CALLS as u128) {
            break usage;
        }
        assert!(
            Instant::now() < deadline,
            "the engine never filed {CALLS} requests for the key: {usage}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };

    let key_row = usage["by_key"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()))
        .expect("the key's row");
    assert_eq!(
        exact(&key_row["spend_micros"]),
        Some(want),
        "the key's spend is the rate card's exact price: {usage}"
    );
    let models = usage["by_member"].as_array().expect("by_member rows");
    assert_eq!(
        models.len(),
        1,
        "every call is filed under the one model lane: {usage}"
    );
    let model_row = &models[0];
    assert_eq!(model_row["member"], MODEL, "the lane is the model: {usage}");
    assert_eq!(
        exact(&model_row["requests"]),
        Some(CALLS as u128),
        "{usage}"
    );
    assert_eq!(
        exact(&model_row["spend_micros"]),
        Some(want),
        "the model's spend is the rate card's exact price: {usage}"
    );
    assert_eq!(
        exact(&usage["total"]["spend_micros"]),
        Some(want),
        "{usage}"
    );
}

/// MONEY: a call a pool fails over is billed at the price of the member that SERVED it, never at
/// the price of the member that failed nor under the unit's admitted plane lane. The failing
/// member is priced cheaper, so a call billed on the wrong lane cannot reach the exact figure.
#[test]
fn priced_llm_failover_is_billed_at_the_serving_members_exact_price() {
    const FAILING: &str = "failing-model";
    const SERVING: &str = "serving-model";
    let failing = Scripted::start(503, &json!({ "error": { "message": "overloaded" } }));
    let serving = Scripted::start(200, &chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("usage-failover")
        .keyless_provider("down", "openai", &failing.url(""))
        .keyless_provider("up", "openai", &serving.url(""))
        .section(&format!(
            "pools:\n  models:\n    {FAILING}:\n      provider: down\n    {SERVING}:\n      \
             provider: up\n  \
             priced:\n    members:\n      - {{ model: failing-model }}\n      - {{ model: serving-model }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
            rate_entry(FAILING, 1, 1),
            rate_entry(SERVING, INPUT_UTOK, OUTPUT_UTOK)
        ))
        .boot();
    // Granted the one pool it calls (key access is deny by default).
    let key = node.mint(&json!({ "name": "usage-failover", "allowed_pools": ["priced"] }));

    let chat = json!({ "model": "priced", "messages": [{ "role": "user", "content": "ping" }] })
        .to_string();
    for call in 0..CALLS {
        let reply = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            chat.as_bytes(),
        );
        assert_eq!(reply.status, 200, "call {call} is served: {}", reply.text());
    }
    assert_eq!(
        serving.posts("chat/completions"),
        CALLS,
        "the serving member answered every call"
    );

    let per_call =
        u128::from(PROMPT_TOKENS) * INPUT_UTOK + u128::from(COMPLETION_TOKENS) * OUTPUT_UTOK;
    let want = per_call * CALLS as u128;
    assert_eq!(want, 190_000, "the fixture's own arithmetic");
    let deadline = Instant::now() + WAIT;
    let usage = loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(
            reply.status,
            200,
            "the usage read prices every served call: {}",
            reply.text()
        );
        let usage = reply.json();
        if exact(&usage["total"]["requests"]) == Some(CALLS as u128) {
            break usage;
        }
        assert!(
            Instant::now() < deadline,
            "the engine never filed {CALLS} requests: {usage}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert_eq!(
        exact(&usage["total"]["spend_micros"]),
        Some(want),
        "the spend is the serving member's exact price: {usage}"
    );
    let rows = usage["by_member"].as_array().expect("by_member rows");
    let serving_row = rows
        .iter()
        .find(|row| row["member"] == SERVING)
        .unwrap_or_else(|| panic!("the serving member's lane has a row: {usage}"));
    assert_eq!(
        exact(&serving_row["requests"]),
        Some(CALLS as u128),
        "{usage}"
    );
    assert_eq!(exact(&serving_row["spend_micros"]), Some(want), "{usage}");
    assert!(
        rows.iter()
            .filter(|row| row["member"] != SERVING)
            .all(|row| exact(&row["spend_micros"]) == Some(0)),
        "nothing is billed on a lane that did not serve: {usage}"
    );
}

/// PROM-145573c033fbe408 (docs/protocols "fields the target protocol cannot express", OpenAI
/// `stream_options`): "honoured by Busbar, not forwarded: the caller's stream states usage as
/// include_usage asks, and each far end is asked for its usage in its own dialect". An OpenAI far
/// end streams three chunks and a final usage chunk. A caller asking `stream_options:
/// {include_usage: true}` gets a stream that carries a usage chunk stating the far end's counts; a
/// caller that does not ask gets a stream with no usage chunk; and the far end is asked for its
/// usage in its own dialect both times.
#[test]
fn the_callers_stream_states_usage_exactly_as_include_usage_asks() {
    use std::io::Write as _;
    use std::sync::{Arc, Mutex};

    const CHUNKS: [&str; 4] = [
        r#"{"id":"cx-usage","object":"chat.completion.chunk","created":1,"model":"usage-model","choices":[{"index":0,"delta":{"role":"assistant","content":"Red"},"finish_reason":null}]}"#,
        r#"{"id":"cx-usage","object":"chat.completion.chunk","created":1,"model":"usage-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
        r#"{"id":"cx-usage","object":"chat.completion.chunk","created":1,"model":"usage-model","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":1,"total_tokens":6}}"#,
        "[DONE]",
    ];
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the far end");
    let port = listener.local_addr().expect("its address").port();
    let asked: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let seen = Arc::clone(&asked);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut conn = conn;
                let Some((_, body)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                seen.lock().expect("the requests").push(body);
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
    let node = Deployment::new("stream-usage")
        .keyless_provider("mock", "openai", &format!("http://127.0.0.1:{port}"))
        .section(
            "pools:\n  models:\n    usage-model:\n      provider: mock\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             e2e:\n    members:\n      - { model: usage-model }\n",
        )
        .boot();
    let key = node.mint(&json!({ "name": "stream-usage", "allowed_pools": ["e2e"] }));
    // The caller's stream: each `data:` payload that is JSON.
    let stream = |include_usage: Option<bool>| -> Vec<Value> {
        let mut body = json!({
            "model": "e2e", "stream": true,
            "messages": [{ "role": "user", "content": "Name a colour." }],
        });
        if let Some(include) = include_usage {
            body["stream_options"] = json!({ "include_usage": include });
        }
        let reply = post_json(
            node.data,
            "/v1/chat/completions",
            &key.token,
            body.to_string().as_bytes(),
        );
        assert_eq!(reply.status, 200, "the stream is served: {}", reply.text());
        reply
            .text()
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .filter_map(|data| busbar_contract::json::parse_value(data.trim()).ok())
            .collect()
    };
    let usage_chunks = |events: &[Value]| -> Vec<Value> {
        events
            .iter()
            .filter(|event| event["usage"].is_object())
            .cloned()
            .collect()
    };

    let asked_for = stream(Some(true));
    let stated = usage_chunks(&asked_for);
    assert_eq!(
        stated.len(),
        1,
        "include_usage: true puts one usage chunk in the caller's stream: {asked_for:?}"
    );
    assert_eq!(
        (
            stated[0]["usage"]["prompt_tokens"].as_u64(),
            stated[0]["usage"]["completion_tokens"].as_u64()
        ),
        (Some(5), Some(1)),
        "the usage chunk states the far end's counts: {}",
        stated[0]
    );
    for include_usage in [None, Some(false)] {
        let unasked = stream(include_usage);
        assert!(
            usage_chunks(&unasked).is_empty(),
            "a caller that does not ask ({include_usage:?}) gets no usage chunk: {unasked:?}"
        );
    }
    let asked = asked.lock().expect("the requests");
    assert_eq!(asked.len(), 3, "each stream reached the far end once");
    for request in asked.iter() {
        let request =
            busbar_contract::json::parse_value(std::str::from_utf8(request).unwrap_or(""))
                .expect("the far end was asked in JSON");
        assert_eq!(
            request["stream_options"]["include_usage"].as_bool(),
            Some(true),
            "the OpenAI far end is asked for its usage in its own dialect: {request}"
        );
    }
}
