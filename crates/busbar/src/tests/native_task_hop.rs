// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TASK-HOP (XRAY-155 principle 7: "a request never hops threads or tasks in busbar code"), end to
//! end on the shared native-listener fixture (`native_listener_fixture.rs`).
//!
//! 1.5.5 served a request inside its connection's task: one `tokio::spawn` per connection
//! (v155 `src/tls.rs:597-599`), none per request. The native listener already prepares and
//! delivers a kept-alive connection's requests in place (SPEED-NO-TASK-PER-REQ); a request on a
//! route that opens no unit (a catalog listing, a public, verified-unbilled or signed route) must
//! also run its plane session in place, so it spawns no task of its own
//! ([`busbar_contract::work_count::Work::TaskSpawn`]).

use super::*;

use crate::native_listener_fixture::{
    plane_deployment, with_native_fixture, ScriptedUpstream, CHAT_ANSWER,
};

/// Requests answered before counting, to take first-use work out of the measurement.
const WARM: usize = 1;
/// Requests counted; the count is the lowest of these, so a spawn tallied by a test running beside
/// this one in only some of the runs does not raise it.
const RUNS: usize = 3;

/// One anonymous listing call (`GET /v1/models`, the plane's catalog route: it opens no unit):
/// its status and body.
async fn listing(client: &reqwest::Client, addr: std::net::SocketAddr) -> (u16, String) {
    let resp = client
        .get(format!("http://{addr}/v1/models"))
        .send()
        .await
        .expect("the native listener answers the listing");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("the listing reads"))
}

/// A request that opens no unit runs its plane session in its connection's task: zero task spawns
/// per request, on a kept-alive connection, and it is still answered by its plane.
#[tokio::test]
async fn a_request_that_opens_no_unit_spawns_no_task() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    with_native_fixture(plane_deployment(&upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        // One client: its requests share one kept-alive connection, whose one task is the only
        // task a request may run in.
        let client = reqwest::Client::new();
        for _ in 0..WARM {
            let (status, body) = listing(&client, addr).await;
            assert_eq!(status, 200, "the warm-up listing is answered: {body}");
        }
        let mut fewest = u64::MAX;
        for run in 0..RUNS {
            let before = busbar_contract::work_count::task_spawns();
            let (status, body) = listing(&client, addr).await;
            let spawned = busbar_contract::work_count::task_spawns().wrapping_sub(before);
            assert_eq!(status, 200, "run {run}: the listing is answered: {body}");
            let listed = busbar_contract::json::parse_value(body.as_bytes())
                .expect("the listing is a JSON document");
            assert_eq!(
                listed["object"], "list",
                "run {run}: the plane renders its listing: {body}"
            );
            fewest = fewest.min(spawned);
        }
        assert_eq!(
            fewest, 0,
            "a request that opens no unit spawns no task of its own (1.5.5: none per request, \
             v155 src/tls.rs:597-599); it runs its plane session in its connection's task"
        );
        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
