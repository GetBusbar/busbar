// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 COLD PATH, A BUCKET BUDGETED AFTER BOOT (designer 1A-SWITCH bar 2): boot hydrate tracks the
//! buckets budgeted when the node boots; a group (or key) budgeted later must be tracked by the
//! cold-read loop's own tick ([`GovState::track_budgeted`], run before each `cold_read_tick`), or
//! that bucket's limits stay per node until a restart.

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::VirtualKey;
use crate::off_path::governance::persistence::node_cells::node_cell_puts;
use crate::persistence::commit::SubmitResult;
use busbar_contract::persistence::{Candidate, Decision, PreparedCandidate, CANDIDATE_VERSION};
use busbar_contract::Secret;

const NOW: u64 = 1_700_000_000;
const LATE: &str = "fleet2-late-group";

/// The cost scheme at boot: no group at all.
fn at_boot() -> CostBasis {
    CostBasis::resolve_parts(None, 0, &BTreeMap::new())
}

/// The cost scheme published after boot: group `LATE` capping 1000 requests a day.
fn later() -> CostBasis {
    let groups = BTreeMap::from([(
        String::from(LATE),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                selected: None,
                of: None,
                metric: LimitMetric::Requests,
                amount: 1_000,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

fn key() -> VirtualKey {
    VirtualKey {
        id: String::from("vk_fleet2_late"),
        generation_hash: String::from("h:vk_fleet2_late"),
        name: String::from("vk_fleet2_late"),
        enabled: true,
        group: Some(String::from(LATE)),
        revision: 1,
        ..Default::default()
    }
}

/// Another node's (journal node 2) committed requests on `bucket`.
async fn other_node_commits(store: &CoreStore, bucket: &str, window: u64, requests: i128) {
    let row = UsageCell {
        bucket: bucket.to_owned(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    };
    let write = node_cell_puts(2, [(&row, requests)], &BTreeMap::new()).expect("own-row puts");
    let id = store.next_id().expect("an attempt id");
    let candidate = PreparedCandidate::new(Candidate {
        id,
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: write.mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .expect("a valid candidate");
    let submission = store.submit(candidate).await.expect("submitted");
    match submission.result {
        SubmitResult::Decided(decision) => {
            assert!(matches!(decision.as_ref(), Decision::Applied(_)), "applied");
        }
        _ => panic!("the candidate was not decided"),
    }
}

/// A group first budgeted after boot: the node admits on it (its cell holds only its own count),
/// another node has spent on it. After the loop's tracking and ONE cold read, the node's cell holds
/// the other node's spend too. RED at money/SWITCH-3 75664e9379: nothing tracks a bucket budgeted
/// after boot (`ColdReads::track` has no production caller), so the cold read never reads it and
/// the cap stays per node until a restart.
#[tokio::test]
async fn a_bucket_first_budgeted_after_boot_sees_another_nodes_spend_after_one_cold_read() {
    let core = crate::real_store::core().await;
    let g = GovState::new_with_core(core.clone(), None, None)
        .await
        .expect("native Store constructs");
    let mut reads = g
        .hydrate_node_budgets(&at_boot(), 1, NOW)
        .await
        .expect("the node boots");
    assert_eq!(reads.tracked(), 0, "nothing budgeted at boot");

    let cost = Arc::new(later());
    let bucket = crate::cost::group_bucket_id(LATE, "day", None);
    let window = budget_window("day", NOW);
    other_node_commits(&core, &bucket, window, 3).await;
    g.try_admit(&cost, &key(), "", NOW).expect("admits");

    g.track_budgeted(&mut reads, &cost);
    let tick = g
        .cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| false, NOW)
        .await;
    assert!(tick.failed.is_empty(), "{tick:?}");
    let requests = g
        .budget
        .read(&bucket)
        .get(bucket.as_str())
        .map_or(0, |cell| cell.requests);
    assert_eq!(
        requests, 4,
        "the node's own 1 plus the other node's 3, after one cold read"
    );
}
