// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CUSTODY-NEVER-RETURNS (PT1 triage, FINDING SUSTAINED-LOAD-a6bf788039): under sustained load the
//! gateway answered 503 "usage custody is at capacity" with only 2 requests in flight. One count
//! decides that answer: the terminal backlog of governed admission (`AdmissionGate::terminal`, the
//! `ended` entries of the unit checkpoint book). `AdmissionGate::enter` refuses once the backlog
//! reaches `MAX_PENDING_CHECKPOINTS` (20,000). If each ordinary request (served 200, delivered
//! whole) left one entry behind, the cap would be reached after 20,000 requests at any settle rate.
//!
//! This test checks the ordinary path on the real native listener fixture: the application Store,
//! its money book, the linked llm plane, and the production budget flusher and node pulse running
//! on their own ticks. The test drives no settlement itself. Checking that the backlog is back to
//! 0 after EVERY request is stronger than sending more than 20,000 requests and waiting for a 503:
//! one entry kept per request shows up after the first request, and no debug build reaches 20,000
//! settled units within the fixture's time budget. The checks:
//! - one request at a time: after each one, the backlog, the live governed admissions, the
//!   process places, the node's installed and terminal entries and its open money units are all 0;
//! - a back-to-back run: every request is answered 200, then everything returns to 0;
//! - two requests at once, repeated: both are answered 200, then everything returns to 0.

use std::time::Duration;

use busbar_kernel::governance::drain::{AdmissionGate, MAX_PENDING_CHECKPOINTS};

use crate::native_listener_fixture::{
    plane_deployment, with_native_fixture, NativeFixture, ScriptedUpstream, CHAT_ANSWER, POOL,
};

/// Requests sent one at a time, each followed by the check that everything returned to 0.
const ONE_BY_ONE: usize = 24;
/// Requests sent back to back on one kept-alive connection, with no wait between them.
const BACK_TO_BACK: usize = 512;
/// Rounds of two requests sent at once (the finding's concurrency).
const PAIRS: usize = 8;
/// How long a finished request may take to give everything back: many flusher ticks
/// (`advanced.usage_flush_interval_ms`, 100 ms) and node pulses. Only custody that never returns
/// fails this bound.
const RETURN_WITHIN: Duration = Duration::from_secs(10);
/// The same bound after the back-to-back run, which leaves a settlement backlog.
const DRAIN_WITHIN: Duration = Duration::from_secs(45);

/// What the gateway still holds for finished requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    /// The terminal backlog: the count the 503 "usage custody is at capacity" is decided on.
    backlog: u64,
    /// Live governed admissions (each grant's gate hold).
    live: u64,
    /// The process admission's places in use.
    places: usize,
    /// Native units installed on the node.
    installed: usize,
    /// Entries in the node's terminal book.
    terminal: usize,
    /// Money units still open on the node.
    open: usize,
}

const NOTHING: Held = Held {
    backlog: 0,
    live: 0,
    places: 0,
    installed: 0,
    terminal: 0,
    open: 0,
};

fn held(fixture: &NativeFixture, gate: &AdmissionGate) -> Held {
    Held {
        backlog: gate.terminal(),
        live: gate.live(),
        places: fixture.admission.places_in_use(),
        installed: fixture.node.native_pending(),
        terminal: fixture.node.terminal_pending(),
        open: fixture.node.native_open_unit_count(),
    }
}

/// Waits up to `within` until the gateway holds nothing for finished requests. On timeout,
/// returns what it still holds.
async fn returned(
    fixture: &NativeFixture,
    gate: &AdmissionGate,
    within: Duration,
) -> Result<(), Held> {
    tokio::time::timeout(within, async {
        while held(fixture, gate) != NOTHING {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| held(fixture, gate))
}

/// One ordinary anonymous chat call on the fixture's priced pool: its status and body.
async fn call(client: &reqwest::Client, addr: std::net::SocketAddr) -> (u16, String) {
    let response = client
        .post(format!("http://{addr}/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"model":"{POOL}","messages":[{{"role":"user","content":"hi"}}]}}"#
        ))
        .send()
        .await
        .expect("the native listener answers the chat call");
    let status = response.status().as_u16();
    (
        status,
        response.text().await.expect("the chat answer reads"),
    )
}

/// The request was served. A custody refusal is named as such, with the backlog it was refused at.
fn served(what: &str, (status, body): &(u16, String), gate: &AdmissionGate) {
    assert!(
        !body.contains("custody is at capacity"),
        "{what}: answered {status} usage custody at capacity, backlog {} of {}: {body}",
        gate.terminal(),
        gate.cap()
    );
    assert_eq!(*status, 200, "{what} is served: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_requests_give_their_usage_custody_back_and_never_reach_the_cap() {
    let upstream = ScriptedUpstream::start(CHAT_ANSWER.to_owned());
    with_native_fixture(plane_deployment(&upstream), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(crate::recv_shutdown(shutdown_rx));
        let governance = fixture
            .app
            .load()
            .governance
            .clone()
            .expect("the App governs its money on the application Store");
        let gate = std::sync::Arc::clone(governance.admissions());
        assert_eq!(
            gate.cap(),
            MAX_PENDING_CHECKPOINTS,
            "the production terminal-backlog cap"
        );
        assert_eq!(held(&fixture, &gate), NOTHING, "a fresh gateway holds nothing");

        // One at a time. The unit is installed on the node before its answer, so `installed == 0`
        // afterwards means it retired, which needs its checkpoint removal to be acknowledged; the
        // backlog then falls with the removal of its book entry.
        let client = reqwest::Client::new();
        for request in 1..=ONE_BY_ONE {
            let answer = call(&client, addr).await;
            served(&format!("request {request} of {ONE_BY_ONE}"), &answer, &gate);
            if let Err(still) = returned(&fixture, &gate, RETURN_WITHIN).await {
                panic!(
                    "request {request} of {ONE_BY_ONE} (one at a time) never gave its custody \
                     back within {RETURN_WITHIN:?}: {still:?}"
                );
            }
        }

        // Back to back: none is refused, and the backlog this leaves drains to 0.
        let mut peak = 0;
        for request in 1..=BACK_TO_BACK {
            let answer = call(&client, addr).await;
            served(
                &format!("back-to-back request {request} of {BACK_TO_BACK}"),
                &answer,
                &gate,
            );
            peak = peak.max(gate.terminal());
        }
        if let Err(still) = returned(&fixture, &gate, DRAIN_WITHIN).await {
            panic!(
                "after {BACK_TO_BACK} back-to-back requests (peak backlog {peak}) custody did not \
                 return within {DRAIN_WITHIN:?}: {still:?}"
            );
        }
        println!("CUSTODY-NEVER-RETURNS: peak terminal backlog {peak} over {BACK_TO_BACK} back-to-back requests");

        // Two at once, each on its own connection: both served, then nothing held.
        let other = reqwest::Client::new();
        for round in 1..=PAIRS {
            let (first, second) = tokio::join!(call(&client, addr), call(&other, addr));
            served(&format!("round {round} of {PAIRS}, first"), &first, &gate);
            served(&format!("round {round} of {PAIRS}, second"), &second, &gate);
            if let Err(still) = returned(&fixture, &gate, RETURN_WITHIN).await {
                panic!(
                    "round {round} of {PAIRS} (two at once) never gave its custody back within \
                     {RETURN_WITHIN:?}: {still:?}"
                );
            }
        }

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
