// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UNW RULING (b), PORT of the custody-cap drain tests (`the_terminal_backlog_cap_refuses_and_
//! clears`, `every_refusal_at_the_custody_cap_is_counted_under_its_own_gate`): after the switch
//! the ONLY durability gates are the outbox bound (`refuses_staging`: the journal's buffer full)
//! and the 2 s stall. Past either bound billable work is refused, EVERY refusal is counted under
//! the money gate (not only the episode's first), and the gate clears by itself after the next
//! good commit.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use busbar_kernel_wal::{Entry, RecordClass};

use crate::distribution::rig::native_admin::flusher_stall::stalling_node;
use crate::root::durability::core_audit::STALL_LIMIT;

#[tokio::test(start_paused = true)]
async fn ported_past_the_stall_limit_every_billable_open_is_refused_and_counted_and_clears_alone() {
    let (faults, journal, node) = stalling_node(8034).await;
    faults.refusing.store(true, Ordering::SeqCst);
    let flusher = tokio::spawn(Arc::clone(&node).run_core_flusher());
    tokio::time::sleep(STALL_LIMIT + Duration::from_secs(1)).await;
    let before = node.money_refusals();
    for _ in 0..3 {
        let refused = node
            .money_gate(tokio::time::Instant::now())
            .expect_err("past the stall limit billable work is refused");
        assert_eq!(refused.status, 503, "{refused:?}");
    }
    assert_eq!(
        node.money_refusals() - before,
        3,
        "every refusal is counted under the money gate, not only the episode's first"
    );
    faults.refusing.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        node.money_gate(tokio::time::Instant::now()).is_ok(),
        "the next good commit clears the gate: {:?}",
        journal.refuses_money()
    );
    flusher.abort();
}

#[tokio::test(start_paused = true)]
async fn ported_past_the_outbox_bound_every_billable_open_is_refused_and_counted() {
    let (faults, journal, node) = stalling_node(8035).await;
    faults.refusing.store(true, Ordering::SeqCst);
    // Fill the journal's bounded buffer (no flusher runs: nothing commits).
    let mut staged = 1;
    while journal.refuses_staging().is_none() && staged < 10_000 {
        if journal
            .stage_run(&[Entry::new(RecordClass::Load, b"widgets".to_vec())])
            .is_err()
        {
            break;
        }
        staged += 1;
    }
    assert!(
        journal.refuses_staging().is_some(),
        "the outbox bound is reached after {staged} lines"
    );
    let before = node.money_refusals();
    for _ in 0..3 {
        node.money_gate(tokio::time::Instant::now())
            .expect_err("past the outbox bound billable work is refused");
    }
    assert_eq!(node.money_refusals() - before, 3, "each refusal is counted");
}
