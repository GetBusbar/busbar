// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, LEDGER M-3 (PROOF-082; the cut v1.5.5 `an_uncounted_local_unit_is_charged_nothing`),
//! end to end on the shared native-listener fixture (`native_listener_fixture.rs`): a real
//! socket, the application Store, its money book and the linked plane on a loopback upstream.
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
    charged, llm_lane_units, retired, with_native_fixture_serving, RateCard, CHAT_ANSWER, MODEL,
    SERVING_POOL,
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

/// A loopback upstream that answers every request with one chat answer and counts every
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

/// How long a staged audit line is given to reach the chain: several flush intervals
/// (`advanced.usage_flush_interval_ms`, default 100 ms) beyond the fixture's own bound.
const SEALED_WITHIN: Duration = Duration::from_secs(10);
/// How long past the first line a second one for the same request is looked for.
const NO_SECOND_LINE: Duration = Duration::from_millis(500);

/// The sealed audit records the money book holds, oldest first.
fn sealed(
    fixture: &crate::native_listener_fixture::NativeFixture,
) -> Vec<busbar_kernel_audit::AuditRecord> {
    fixture
        .book
        .durability
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .audit_records()
        .to_vec()
}

/// OWNER Q7 (25 Nov) with RULE LEDGER-PLANE-DECIDES: a request no plane ledgers still writes
/// exactly ONE audit line, and core invents no count for it. The native plane's listing is such a
/// request (it reports no count): on a keyed, priced deployment with a flat fee, one listing seals
/// exactly one line, under the key's principal, answered 200, carrying no usage line, no fee and
/// no billing evidence; and the key's bucket shows no request, no usage and no spend.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unledgered_request_writes_exactly_one_audit_line_and_no_count() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let (url, reached) = upstream();
    with_native_fixture_serving(card(), MODEL, &url, |fixture| async move {
        let (key, bearer) = fixture.mint_key("q7-audit-line", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = sealed(&fixture).len();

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

        let _ = tokio::time::timeout(SEALED_WITHIN, async {
            while sealed(&fixture).len() <= before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        tokio::time::sleep(NO_SECOND_LINE).await;
        let lines: Vec<_> = sealed(&fixture).into_iter().skip(before).collect();
        assert_eq!(
            lines.len(),
            1,
            "a request no plane ledgers writes exactly one audit line (owner Q7): {lines:#?}"
        );
        let line = &lines[0];
        assert_eq!(
            line.subject,
            busbar_kernel_audit::Subject::PrincipalId(busbar_contract::kept::Text::from(
                Arc::<str>::from(key.id.as_str())
            )),
            "the line names the verified principal"
        );
        assert_eq!(line.unit.status, 200, "the line states the status answered");
        assert!(
            line.usage.lines.is_empty(),
            "core invents no usage for a request no plane ledgers: {:?}",
            line.usage.lines
        );
        assert_eq!(line.usage.fee_count, 0, "and no fee");
        assert!(line.unit.billing.is_none(), "and no billing evidence");

        assert_eq!(
            fixture.node.native_open_unit_count(),
            0,
            "no money unit is open"
        );
        let (requests, tokens, spend) = charged(&fixture, &key.id).await;
        assert_eq!(requests, 0, "core invents no request count");
        assert_eq!(
            tokens,
            busbar_contract::Count::from(0u64),
            "no usage row is written"
        );
        assert_eq!(spend, 0, "no fee is charged");

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// Q7 CHANGE c1 (2A-sec): the one line of an unledgered verified request answered with a refusal
/// is sealed as that refusal, never as Completed. The listing with a malformed catalog selector
/// (`?catalog=other`) is refused 400 by the plane's render: exactly one line, its outcome a
/// refusal, its finish an error, and the status answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unledgered_request_answered_with_a_refusal_seals_the_refusal_not_completed() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let (url, _reached) = upstream();
    with_native_fixture_serving(card(), MODEL, &url, |fixture| async move {
        let (key, bearer) = fixture.mint_key("q7-refused-line", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = sealed(&fixture).len();

        let listing = reqwest::Client::new()
            .get(format!("http://{addr}/v1/models?catalog=other"))
            .bearer_auth(&bearer)
            .send()
            .await
            .expect("the native listener answers the listing");
        let status = listing.status().as_u16();
        let body = listing.text().await.expect("the listing reads");
        assert!(
            (400..600).contains(&status),
            "a malformed catalog selector is refused: {status} {body}"
        );
        retired(&fixture.node).await;

        let _ = tokio::time::timeout(SEALED_WITHIN, async {
            while sealed(&fixture).len() <= before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        tokio::time::sleep(NO_SECOND_LINE).await;
        let lines: Vec<_> = sealed(&fixture).into_iter().skip(before).collect();
        assert_eq!(
            lines.len(),
            1,
            "a refused request no plane ledgers writes exactly one audit line: {lines:#?}"
        );
        let line = &lines[0];
        assert_eq!(
            line.subject,
            busbar_kernel_audit::Subject::PrincipalId(busbar_contract::kept::Text::from(
                Arc::<str>::from(key.id.as_str())
            )),
            "the line names the verified principal"
        );
        assert_eq!(
            line.unit.status, status,
            "the line states the status answered"
        );
        assert!(
            matches!(
                line.outcome.unit_end,
                busbar_contract::caps::Outcome::Refused(..)
                    | busbar_contract::caps::Outcome::Failed(..)
            ),
            "a refused answer is never sealed Completed: {:?}",
            line.outcome.unit_end
        );
        assert_eq!(
            line.outcome.finish,
            busbar_kernel_audit::FinishClass::Error,
            "a refused answer finishes in error"
        );
        assert!(line.usage.lines.is_empty(), "no usage");
        assert_eq!(line.usage.fee_count, 0, "no fee");

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
