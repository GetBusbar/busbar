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

use crate::native_listener_fixture::{
    llm_lane_units, retired, with_native_fixture_serving, NativeFixture, RateCard, CHAT_ANSWER,
    MODEL, SERVING_POOL,
};

/// The flat fee the card states (cents per request): a counted request carries it.
const PER_REQUEST_FEE: i64 = 1;

/// The card this test states: [`MODEL`] per token, every other declared class explicitly free,
/// and a flat fee, so an uncounted answer that were charged anything would show it.
fn card() -> RateCard {
    RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(2000, 8000, 0, 2000) } }),
        per_request_fee: PER_REQUEST_FEE,
    }
}

/// A loopback upstream that answers every request with one OpenAI chat answer and counts every
/// request it was sent, whatever its method (a listing proxied upstream would be a GET).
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
                crate::test_common::upstream::respond(&mut conn, 200, &CHAT_ANSWER);
            });
        }
    });
    (url, reached)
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

/// LEDGER M-3 end to end: the native plane's uncounted local answer (its listing) on a keyed,
/// priced deployment is answered, reaches no upstream, and is charged nothing; the same key's
/// served chat call afterwards is counted once.
// A multi-thread runtime, as `main` boots on: the serving fixture's `{file:}` signing key is
// resolved by a synchronous reader that hands the resolve to the boot's runtime and waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncounted_native_local_answer_is_charged_nothing() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let (url, reached) = upstream();
    with_native_fixture_serving(card(), MODEL, &url, |fixture| async move {
        assert_eq!(fixture.per_request_fee, PER_REQUEST_FEE, "the stated fee");
        let (key, bearer) = fixture.mint_key("p082-local", &[SERVING_POOL]).await;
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
        assert!(
            body.contains(SERVING_POOL),
            "the listing shows the key's granted pool: {body}"
        );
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
        let (requests, tokens, spend) = charged(&fixture, &key.id).await;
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
            .json(&busbar_contract::json::json!({
                "model": SERVING_POOL,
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
        let (requests, _, spend) = charged(&fixture, &key.id).await;
        assert_eq!(
            requests, 1,
            "the served call is counted, the listing is not"
        );
        assert!(
            spend >= PER_REQUEST_FEE,
            "the served call carries its fee, so the read sees a charge: {spend}"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
