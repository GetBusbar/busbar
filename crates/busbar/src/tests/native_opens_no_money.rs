// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, LEDGER M-1 and M-2 (PROOF-081), with the ungrouped-key row of the same cut
//! (`cut-root/TESTS.tsv` 387), end to end on the shared native-listener fixture
//! (`native_listener_fixture.rs`): a real socket, the application Store, its money book, the node
//! the listener posts to, and the linked plane serving one model on a loopback upstream.
//!
//! | test | row | what is counted |
//! |---|---|---|
//! | [`an_unrouted_request_is_refused_before_admission_and_opens_no_hold`] | M-1 | the key's request count, open money units, node holds |
//! | [`an_anonymous_unit_on_an_open_claim_routes_and_opens_no_money`] | M-2 | no unit installed, open money units, node holds |
//! | [`an_ungrouped_key_is_authed_but_unlimited_and_admission_never_blocks`] | M-6 (native half) | every call admitted, the key's request count and spend, open money units |

use super::*;

use crate::native_listener_fixture::{
    llm_lane_units, plane_deployment, retired, with_native_fixture, with_native_fixture_serving,
    NativeFixture, RateCard, ScriptedUpstream, CHAT_ANSWER, MODEL, POOL, SERVING_POOL,
};
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

/// How long a count the money book settles after the answer is given to arrive: the bound the
/// fixture's own waits use.
const SETTLE: Duration = Duration::from_secs(10);

/// One chat-completions call naming `model`, presenting `bearer`, over a real socket: its status and
/// body.
async fn keyed_chat(addr: std::net::SocketAddr, bearer: &str, model: &str) -> (u16, String) {
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .bearer_auth(bearer)
        .json(&busbar_contract::json::json!({
            "model": model,
            "messages": [{"role": "user", "content": "ping"}],
        }))
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("the chat answer reads"))
}

/// The key's usage over its whole window, as the admin API derives it: its admitted requests and
/// its spend (request fees included).
async fn usage(fixture: &NativeFixture, key: &str) -> busbar_kernel::governance::DerivedUsage {
    let app = fixture.app.load();
    app.governance
        .as_ref()
        .expect("the App governs keys on the application Store")
        .usage_for_async(&app.cost, key, busbar_kernel::store::now())
        .await
        .expect("the key's usage reads")
        .expect("the minted key exists")
}

/// The key's usage once it shows `requests` admissions (or once [`SETTLE`] has passed): the
/// caller then asserts it exactly.
async fn settled_usage(
    fixture: &NativeFixture,
    key: &str,
    requests: u64,
) -> busbar_kernel::governance::DerivedUsage {
    let _ = tokio::time::timeout(SETTLE, async {
        while usage(fixture, key).await.requests < requests {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    usage(fixture, key).await
}

/// No money unit is open on the node and no hold remains on its end post.
fn no_money_open(fixture: &NativeFixture, case: &str) {
    assert_eq!(
        fixture.node.native_open_unit_count(),
        0,
        "{case}: no money unit stays open"
    );
    assert_eq!(
        fixture
            .served
            .post
            .as_ref()
            .expect("the fixture's end post")
            .open_units(),
        0,
        "{case}: no node hold remains"
    );
}

async fn stop(
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    serving: tokio::task::JoinHandle<()>,
) {
    shutdown_tx.send(()).expect("signal the listener to stop");
    tokio::time::timeout(Duration::from_secs(2), serving)
        .await
        .expect("the listener stops once shutdown fires")
        .expect("the listener task joins");
}

/// LEDGER M-1: a keyed chat call naming a model no route serves is refused not-found before
/// admission. No upstream is dialled, nothing is counted against the key (its request count is
/// unchanged), and no money unit or node hold is left open.
// A multi-thread runtime, as `main` boots on: the serving fixture's `{file:}` signing key is
// resolved by a synchronous reader that hands the resolve to the boot's runtime and waits
// (`BootSecrets::resolve_blocking`), which a current-thread runtime could never run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unrouted_request_is_refused_before_admission_and_opens_no_hold() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    let posts = Arc::clone(&upstream.posts);
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        // A flat fee, so a request wrongly admitted would show in the key's spend as well.
        per_request_fee: 1,
    };
    let url = format!("http://127.0.0.1:{}", upstream.port);
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let (key, bearer) = fixture.mint_key("p081-unrouted", &[SERVING_POOL]).await;
        let before = usage(&fixture, &key.id).await;
        assert_eq!(before.requests, 0, "precondition: nothing admitted yet");

        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let (status, body) = keyed_chat(addr, &bearer, "nowhere").await;
        // The caller is told no route serves the model, never that an upstream failed: nothing
        // was dialled.
        assert_eq!(status, 404, "no route serves the model: {body}");
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no upstream is dialled"
        );
        retired(&fixture.node).await;
        no_money_open(&fixture, "unrouted");
        // Anything a wrong admission had charged is in the book by now.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after = usage(&fixture, &key.id).await;
        assert_eq!(
            after.requests, before.requests,
            "no destination can acquire a paid admission"
        );
        assert_eq!(after.spend_cents, before.spend_cents, "nothing is charged");

        stop(shutdown_tx, serving).await;
    })
    .await;
}

/// LEDGER M-2: on the open chain (`auth: { chain: [anonymous] }`) an anonymous caller, presenting
/// nothing, is routed on a route that moves no money (the plane's model listing, its admission
/// `listing`): it is answered with the plane's listing, no unit is installed on the node, no
/// upstream is dialled, and no money unit or node hold is open.
#[tokio::test]
async fn an_anonymous_unit_on_an_open_claim_routes_and_opens_no_money() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    let posts = Arc::clone(&upstream.posts);
    with_native_fixture(plane_deployment(&upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/v1/models"))
            .send()
            .await
            .expect("the native listener answers the listing");
        let status = resp.status().as_u16();
        let body = resp.text().await.expect("the listing reads");
        assert_eq!(status, 200, "the anonymous caller is routed: {body}");
        let listing = busbar_contract::json::parse_value(body.as_bytes())
            .expect("the listing is a JSON document");
        // The plane's own listing answer, not a refusal. Which names it shows is the catalog's
        // claim, not this money row's.
        assert_eq!(
            listing["object"], "list",
            "the plane answers its listing: {body}"
        );
        // The catalog lists what the caller may use: the anonymous caller is granted exactly
        // the pool `POOL`, so it is listed; the model behind it is not granted by name and is
        // never shown (a listing never widens a grant).
        let ids: Vec<String> = listing["data"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item["id"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            ids.iter().any(|id| id == POOL),
            "the anonymous caller's granted pool `{POOL}` is listed: {body}"
        );
        assert!(
            !ids.iter().any(|id| id == MODEL),
            "a pool grant does not list the model behind it by name: {body}"
        );
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no upstream is dialled"
        );
        // Read at once, before any pulse: a route that moves no money never installs a unit.
        assert_eq!(
            fixture.node.native_pending(),
            0,
            "no native unit is installed"
        );
        assert_eq!(
            fixture.node.terminal_pending(),
            0,
            "nothing enters the terminal book"
        );
        no_money_open(&fixture, "anonymous listing");

        stop(shutdown_tx, serving).await;
    })
    .await;
}

/// An ungrouped key is authed but unlimited: a key minted with no `group` is verified by the
/// `keys` chain and every call it makes is admitted and served. Each admission is counted (its
/// request count is the number of calls) and each request fee accrues to its spend with no cap
/// blocking it; every unit's money closes at its end.
// A multi-thread runtime, for the serving fixture's signing key (as above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ungrouped_key_is_authed_but_unlimited_and_admission_never_blocks() {
    /// The calls the key makes.
    const CALLS: u64 = 5;
    /// The flat fee each admitted call is charged (cents).
    const FEE_CENTS: i64 = 30;
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    let posts = Arc::clone(&upstream.posts);
    // Per-token rates far below a cent over these calls: the spend is the request fees alone.
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        per_request_fee: FEE_CENTS,
    };
    let url = format!("http://127.0.0.1:{}", upstream.port);
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        assert_eq!(
            fixture.per_request_fee, FEE_CENTS,
            "the stated fee is resolved"
        );
        let (key, bearer) = fixture.mint_key("p081-ungrouped", &[SERVING_POOL]).await;
        assert!(
            key.group.is_none(),
            "precondition: the key under test carries no group"
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        for call in 1..=CALLS {
            let (status, body) = keyed_chat(addr, &bearer, SERVING_POOL).await;
            assert_eq!(
                status, 200,
                "an ungrouped key is authed but UNLIMITED: call #{call} must be served: {body}"
            );
            retired(&fixture.node).await;
        }
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            usize::try_from(CALLS).expect("fits"),
            "every call reached the upstream exactly once"
        );
        let used = settled_usage(&fixture, &key.id, CALLS).await;
        assert_eq!(used.requests, CALLS, "every admission was counted");
        assert_eq!(
            used.spend_cents,
            i64::try_from(CALLS).expect("fits") * FEE_CENTS,
            "an ungrouped key accrues its fees without any cap blocking its admission"
        );
        no_money_open(&fixture, "ungrouped");

        stop(shutdown_tx, serving).await;
    })
    .await;
}
