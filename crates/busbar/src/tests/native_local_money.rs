// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, LEDGER M-3 (PROOF-082; the cut v1.5.5 `an_uncounted_local_unit_is_charged_nothing`),
//! end to end on the shared native-listener fixture (`native_listener_fixture.rs`): a real
//! socket, the application Store, its money book and the linked LLM plane on a loopback upstream.
//!
//! The native plane's own local answer is its listing (`GET /v1/models`, ROUTE_CATALOG): core
//! builds the list of what the key may see, the plane renders it, and no upstream is reached. It
//! reports no count, so it is charged nothing: no request against the key's limits, no flat fee,
//! no usage, no money left open, exactly as v1.5.5 charged an uncounted local unit. A chat call on
//! the same key afterwards is counted, so the read that shows nothing is a read that sees a charge.
//!
//! The seam half (an uncounted unit nothing ran under is released whole; one that ran keeps its
//! request and bills no money; an estimate-only one keeps its request) is proven in busbar-kernel
//! `plane_driver/tests/money_tests.rs`.

use super::*;

use crate::native_listener_fixture::{with_native_fixture_serving, NativeFixture, RateCard};

/// The model the fixture's plane serves, the one lane the stated card prices.
const MODEL: &str = "fixture-model";
/// The flat fee the card states (cents per request): a counted request carries it.
const PER_REQUEST_FEE: i64 = 1;

/// The card this test states: [`MODEL`] per token, every open class explicit, and a flat fee, so
/// an uncounted answer that were charged anything would show it.
fn card() -> RateCard {
    RateCard {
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
        per_request_fee: PER_REQUEST_FEE,
    }
}

/// A loopback upstream that answers every request with one OpenAI chat answer and counts every
/// request it was sent, whatever its method.
fn upstream() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("its address").port()
    );
    let reached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&reached);
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let counted = Arc::clone(&counted);
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let answer = serde_json::json!({
                    "id": "chatcmpl-1",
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
    (url, reached)
}

/// A fresh data key on the App's governance (no grant field named: every pool): its id and its
/// bearer.
async fn key(fixture: &NativeFixture, name: &str) -> (String, String) {
    let app = fixture.app.load();
    let governance = app
        .governance
        .as_ref()
        .expect("the App governs keys on the application Store");
    let now = busbar_kernel::store::now();
    let (record, secret) = governance
        .mint_signed_async(
            busbar_kernel::governance::NewKeySpec {
                name: name.to_owned(),
                ..Default::default()
            },
            now + busbar_kernel::governance::mint_policy::DEFAULT_KEY_TTL_SECS,
            now,
        )
        .await
        .expect("mint a data key");
    let bearer = secret
        .expose(&busbar_kernel::seal::lend())
        .as_str()
        .to_owned();
    (record.id, bearer)
}

/// The key's whole-life bucket as the money book holds it, once every pending budget is
/// flushed: its admission count, its token count and its spend (cents, the flat fee included).
async fn charged(fixture: &NativeFixture, key: &str) -> (u64, busbar_contract::Count, i64) {
    let app = fixture.app.load();
    let governance = app
        .governance
        .as_ref()
        .expect("the App governs its money on the application Store");
    governance.flush_budgets().await;
    let usage = governance
        .derived_bucket_usage_async(
            &app.cost,
            key,
            busbar_kernel::governance::WINDOW_TOTAL,
            true,
            busbar_kernel::store::now(),
        )
        .await
        .expect("the key's bucket reads");
    (usage.requests, usage.tokens, usage.spend_cents)
}

/// Wait until no native unit is installed on the node and its terminal book is empty.
async fn retired(node: &root::plane_node::Node) {
    let gone = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while node.native_pending() != 0 || node.terminal_pending() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        gone.is_ok(),
        "the unit retires: {} installed, {} in the terminal book",
        node.native_pending(),
        node.terminal_pending()
    );
}

/// LEDGER M-3 end to end: the native plane's uncounted local answer (its listing) on a keyed,
/// priced deployment is answered, reaches no upstream, and is charged nothing; the same key's
/// served chat call afterwards is counted once.
#[tokio::test]
async fn an_uncounted_native_local_answer_is_charged_nothing() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let (url, reached) = upstream();
    with_native_fixture_serving(card(), MODEL, &url, |fixture| async move {
        assert_eq!(fixture.per_request_fee, PER_REQUEST_FEE, "the stated fee");
        let (id, bearer) = key(&fixture, "m3-local").await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        let listing = reqwest::Client::new()
            .get(format!("http://{addr}/v1/models"))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("the native listener answers the listing");
        let status = listing.status().as_u16();
        let body = listing.text().await.expect("the listing reads");
        assert_eq!(status, 200, "the plane answers its listing locally: {body}");
        retired(&fixture.node).await;
        assert_eq!(
            reached.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a local answer reaches no upstream"
        );
        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "a local answer leaves no money open"
        );
        let (requests, tokens, spend) = charged(&fixture, &id).await;
        assert_eq!(requests, 0, "an uncounted local answer counts no request");
        assert_eq!(
            tokens,
            busbar_contract::Count::from(0u64),
            "an uncounted local answer bills no usage"
        );
        assert_eq!(spend, 0, "an uncounted local answer is charged no fee");

        // The control: a served chat call on the same key is counted, once.
        let chat = reqwest::Client::new()
            .post(format!("http://{addr}/v1/chat/completions"))
            .bearer_auth(&bearer)
            .json(&serde_json::json!({
                "model": MODEL,
                "messages": [{"role": "user", "content": "ping"}],
            }))
            .send()
            .await
            .expect("the native listener answers the chat call");
        let status = chat.status().as_u16();
        let body = chat.text().await.expect("the chat answer reads");
        assert_eq!(status, 200, "the plane serves the chat call: {body}");
        retired(&fixture.node).await;
        assert_eq!(
            reached.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the chat call reached the upstream once"
        );
        let (requests, _, _) = charged(&fixture, &id).await;
        assert_eq!(
            requests, 1,
            "the served call is counted, the listing is not"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(std::time::Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
