// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH (SW-ADMIN, designer 1A freeze-bar pre-check point 3): after the flip nothing writes
//! the shared usage (`busbar.usage.v1`) or metering (`busbar.meter.v1`) rows again; spend lands in
//! per-node rows and corrections in their own row family. The admin usage views
//! (`GovState::derived_bucket_usage_priced_async` behind `GET usage` / key usage, and
//! `GovState::metering_for_async` behind the metering list) must therefore read through THE ONE
//! reader (`batch::bucket_totals` / `batch::metering_totals`): frozen base + every node's rows +
//! every correction row. RED while they read the shared rows alone (the answer freezes at the base).
//! Fixtures count made-up units (widgets).

use std::collections::BTreeMap;

use busbar_contract::persistence::{
    Candidate, Decision, Mutation, PreparedCandidate, CANDIDATE_VERSION,
};
use busbar_contract::records::{MeteringDelta, UsageLedger};
use busbar_contract::{Secret, COUNT_SCALE};

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::{bucket_totals, metering_totals};
use crate::governance::{budget_window, metering_bucket, GovState};
use crate::off_path::governance::correction_rows::NODE_CORRECTION;
use crate::off_path::governance::persistence::node_cells::{
    family_index_put, family_put, Counter, MeterCell, UsageCell, NODE_METERING, NODE_USAGE,
};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::CoreStore;

const NOW: u64 = 1_700_000_000;
const GROUP: &str = "widgets";
const KEY: &str = "vk_widgets";
const LANE: &str = "widget-lane";
const PROVIDER: &str = "widget-works";

/// One group with a requests cap per day.
fn cost() -> CostBasis {
    let limits = vec![LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Requests,
        amount: 1_000,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }];
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

/// The group's day bucket, its period word and its current window.
fn day_bucket(cost: &CostBasis) -> (String, &'static str, u64) {
    let bucket = cost
        .groups()
        .iter()
        .flat_map(|group| group.buckets.iter())
        .next()
        .expect("the group has a bucket");
    (
        bucket.bucket_id.clone(),
        bucket.window,
        budget_window(bucket.window, NOW),
    )
}

/// Submit one candidate of blind puts; it must apply.
async fn submit(store: &CoreStore, mutations: Vec<Mutation>) {
    let id = store.next_id().expect("an attempt id");
    let candidate = PreparedCandidate::new(Candidate {
        id,
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations,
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

/// Cold path: a frozen base of 10 requests, node 1 commits 3, node 2 commits 4, and a correction
/// (node 3) takes 2 away. The admin usage answer is the one reader's total (15) in the same
/// `DerivedUsage` shape, never the frozen base (10).
#[tokio::test]
async fn admin_usage_get_answers_the_frozen_base_plus_two_nodes_plus_a_correction() {
    let cost = cost();
    let (bucket, period, window) = day_bucket(&cost);
    let core = crate::real_store::core().await;
    core.ledger()
        .put_usage(
            &bucket,
            window,
            &UsageLedger {
                requests: 10,
                billable_requests: 0,
                lanes: Vec::new(),
            },
        )
        .await
        .unwrap();
    let requests = UsageCell {
        bucket: bucket.clone(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    };
    submit(
        &core,
        vec![
            family_put(NODE_USAGE, &requests, 1, 3).unwrap(),
            family_put(NODE_USAGE, &requests, 2, 4).unwrap(),
            family_index_put(NODE_USAGE, window).unwrap(),
            family_put(NODE_CORRECTION, &requests, 3, -2).unwrap(),
            family_index_put(NODE_CORRECTION, window).unwrap(),
        ],
    )
    .await;
    let totals = bucket_totals(&core, &bucket, window).await.unwrap();
    assert_eq!(totals.plain.requests, 15, "the one reader: 10 + 3 + 4 - 2");
    assert!(totals.deficits.is_empty());

    let gov = GovState::new_with_core(core.clone(), None, None)
        .await
        .expect("native Store constructs");
    let stored = gov.stored_cell_async(&bucket, window).await.unwrap();
    assert_eq!(stored.requests, 15, "the stored cell is the one reader's");
    let usage = gov
        .derived_bucket_usage_priced_async(&cost, &bucket, period, true, NOW)
        .await
        .unwrap()
        .expect("priced");
    assert_eq!(
        usage.requests, 15,
        "admin usage answers base + nodes + correction, never the frozen base alone"
    );
    let viewed = gov
        .viewed_bucket_usage_async(&cost, &bucket, period, true, NOW)
        .await
        .unwrap();
    assert_eq!(viewed.requests, 15, "the viewed usage reads the same total");
}

/// Cold path metering: a frozen shared row of 10 requests and 10 billable, node 1 commits 3 of
/// each and node 2 commits 4 of each (metering has no correction family: designer 1A ANSWER,
/// metering deficits). The admin metering list is the one reader's rows (17 / 17), same shape.
#[tokio::test]
async fn admin_metering_list_answers_the_frozen_row_plus_every_node_s_rows() {
    let day = metering_bucket(NOW);
    let core = crate::real_store::core().await;
    core.ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: KEY.into(),
            bucket: day,
            lane: LANE.into(),
            provider: PROVIDER.into(),
            requests: 10,
            billable_requests: 10,
            key_group_at_use: GROUP.into(),
            pricing_version: String::new(),
            priced_from_ms: 7,
            usage_units: BTreeMap::new(),
        })
        .await
        .unwrap();
    let cell = |counter: Counter| MeterCell {
        day,
        key_id: KEY.into(),
        lane: LANE.into(),
        provider: PROVIDER.into(),
        priced_from_ms: 7,
        key_group_at_use: GROUP.into(),
        pricing_version: String::new(),
        counter,
    };
    submit(
        &core,
        vec![
            family_put(NODE_METERING, &cell(Counter::Requests), 1, 3).unwrap(),
            family_put(NODE_METERING, &cell(Counter::BillableRequests), 1, 3).unwrap(),
            family_put(NODE_METERING, &cell(Counter::Requests), 2, 4).unwrap(),
            family_put(NODE_METERING, &cell(Counter::BillableRequests), 2, 4).unwrap(),
            family_index_put(NODE_METERING, day).unwrap(),
        ],
    )
    .await;
    let read = metering_totals(&core, day).await.unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].requests, 17, "the one reader: 10 + 3 + 4");
    assert_eq!(read[0].billable_requests, 17);

    let gov = GovState::new_with_core(core.clone(), None, None)
        .await
        .expect("native Store constructs");
    let listed = gov.metering_for_async(day).await.unwrap();
    assert_eq!(
        listed, read,
        "the admin metering list answers the one reader's rows, never the frozen row alone"
    );
}
