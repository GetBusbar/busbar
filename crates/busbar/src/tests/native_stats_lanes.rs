// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `/stats` lanes read the breaker serving records into (D228, STATS-LANES-FROM-SEATS), end to
//! end on the shared native-listener fixture (`native_listener_fixture.rs`): a real socket and the
//! linked LLM plane serving one model on a loopback upstream that refuses its credential.

use super::*;

use crate::native_listener_fixture::{
    llm_lane_units, retired, with_native_fixture_serving, RateCard, MODEL, SERVING_POOL,
};
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

/// A loopback upstream that refuses every request's credential (401, the OpenAI error body).
fn refusing_upstream() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("its address").port()
    );
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                crate::test_common::upstream::respond(
                    &mut conn,
                    401,
                    &r#"{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}"#,
                );
            });
        }
    });
    url
}

/// One served chat call whose upstream refuses the credential puts the lane hard-down on the
/// breaker serving records into, and `/stats` (the operator's view, no key restriction) states
/// that lane unusable, its breaker open, with the reason the plane's reading of the refusal gave
/// in `dead_reason`. A hard-down recovers on a probe, so it never sets the permanent `dead` latch
/// (docs/circuit-breaker.md "Hard-down vs transient", docs/observability.md `/stats`).
// A multi-thread runtime, as `main` boots on: the serving fixture's `{file:}` signing key is
// resolved by a synchronous reader that hands the resolve to the boot's runtime and waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_states_the_hard_down_reason_of_a_lane_its_upstream_refused_without_the_dead_latch() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let url = refusing_upstream();
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        per_request_fee: 0,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let bearer = fixture.mint("stats-dead-reason", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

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
        assert_ne!(
            status, 200,
            "the refused credential is not a success: {body}"
        );
        retired(&fixture.node).await;

        let stats = busbar_kernel::endpoints::stats(
            busbar_kernel::state::CurrentApp(fixture.app.load()),
            axum::Extension(busbar_kernel::governance::GovCtx::default()),
        )
        .await;
        assert_eq!(stats.status().as_u16(), 200, "/stats answers");
        let stats = axum::body::to_bytes(stats.into_body(), usize::MAX)
            .await
            .expect("the /stats body reads");
        let stats =
            busbar_contract::json::parse_value(&stats[..]).expect("/stats is a JSON document");
        let lane = stats["lanes"]
            .as_array()
            .expect("/stats states its lanes")
            .iter()
            .find(|lane| lane["model"].as_str() == Some(MODEL))
            .cloned()
            .unwrap_or_else(|| panic!("/stats states the served lane {MODEL}: {stats}"));
        assert_eq!(
            lane["dead"].as_bool(),
            Some(false),
            "a hard-down recovers on a probe, so it never sets the permanent dead latch: {lane}"
        );
        assert!(
            lane["dead_reason"]
                .as_str()
                .is_some_and(|why| !why.is_empty()),
            "the hard-down lane states why: {lane}"
        );
        assert_eq!(
            lane["usable"].as_bool(),
            Some(false),
            "a hard-down lane is not usable: {lane}"
        );
        assert_eq!(
            lane["breaker_state"].as_str(),
            Some("open"),
            "a hard-down lane's breaker is open: {lane}"
        );
        assert_eq!(
            lane["availability"].as_str(),
            Some("breaker_open"),
            "a hard-down lane's availability is its open breaker: {lane}"
        );
        assert!(
            lane["cooldown_remaining_s"]
                .as_u64()
                .is_some_and(|secs| secs > 0),
            "a hard-down lane counts down its sticky cooldown: {lane}"
        );
        assert!(
            lane["recovery_hint_ms"].as_u64().is_some_and(|ms| ms > 0),
            "a hard-down lane states when it may recover: {lane}"
        );
        assert_eq!(
            lane["recovery_hint_ms"].as_u64(),
            lane["cooldown_remaining_s"]
                .as_u64()
                .map(|seconds| seconds.saturating_mul(1000)),
            "the recovery hint follows the serving breaker's cooldown: {lane}"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// The value of the lane gauge `family` the scrape states for `lane` in `pool`.
fn lane_gauge(
    families: &[busbar_contract::export_calls::Family],
    family: &str,
    pool: &str,
    lane: &str,
) -> f64 {
    let labelled = |key: &str, value: &str| (key.to_string(), value.to_string());
    families
        .iter()
        .flat_map(|f| &f.samples)
        .find(|sample| {
            sample.name == family
                && sample.labels.contains(&labelled("pool", pool))
                && sample.labels.contains(&labelled("lane", lane))
        })
        .unwrap_or_else(|| panic!("the scrape states {family} for lane {lane} in pool {pool}"))
        .value
        .parse()
        .unwrap_or_else(|e| panic!("{family} is a number: {e}"))
}

/// The scrape's lane gauges (D228, LANE-HEALTH-FROM-SERVING) read the breaker serving records
/// into: after one served chat call whose upstream refused the credential, the pool's lane is
/// stated not available and its breaker not closed.
// A multi-thread runtime, as `main` boots on (see the test above).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scrape_states_a_lane_its_upstream_refused_unavailable() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    busbar_kernel::snapshot::init_for_test(Duration::from_secs(3600));
    let url = refusing_upstream();
    let card = RateCard {
        lanes: busbar_contract::json::json!({ MODEL: { "units": llm_lane_units(1, 1, 0, 1) } }),
        per_request_fee: 0,
    };
    with_native_fixture_serving(card, MODEL, &url, |fixture| async move {
        let bearer = fixture.mint("scrape-dead-lane", &[SERVING_POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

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
        assert_ne!(
            status, 200,
            "the refused credential is not a success: {body}"
        );
        retired(&fixture.node).await;

        // The lane gauges are emitted whatever the money gauges' persistence read answers.
        let app = fixture.app.load();
        let _money = busbar_kernel::snapshot::refresh_scrape_gauges(&app).await;
        let families =
            busbar_kernel::snapshot::snapshot().expect("the actual recorder is installed");
        assert_eq!(
            lane_gauge(
                &families,
                busbar_kernel::snapshot::LANE_AVAILABLE,
                SERVING_POOL,
                MODEL
            ),
            0.0,
            "the lane its upstream refused is not available"
        );
        assert_ne!(
            lane_gauge(
                &families,
                busbar_kernel::snapshot::LANE_STATE,
                SERVING_POOL,
                MODEL
            ),
            0.0,
            "the refused lane's breaker is not closed"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
