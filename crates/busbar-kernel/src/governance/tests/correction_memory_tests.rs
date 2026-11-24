// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH (SW-CORR): an admin usage correction sees the counts this node still holds in
//! memory (accrued, not yet committed). The port of ledger_correction_cases:268 that DEL3 wrote
//! (money/DEL-2 179f56da3a, `ported_book::a_correction_sees_the_counts_still_in_memory`), brought
//! verbatim with the ported rig's chain (a key in a group pooled under a parent group, each
//! daily). When money/DEL-2 lands beside this branch, keep ONE copy of the test.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::count::Count;
use busbar_contract::records::MeteringDelta;
use busbar_kernel_ledger::cost::RawRateEra;

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::state::ledger_adjust::Adjustment;
use crate::governance::{metering_bucket, GovState, VirtualKey};
use crate::persistence::facade::CoreStore;

const LANE: &str = "widget-lane";
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widgets";

fn per_day(amount: u64) -> Vec<LimitCfg> {
    vec![LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Requests,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }]
}

/// A key in a group pooled under a parent group: three buckets on the chain, each daily.
fn cost() -> Arc<CostBasis> {
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

fn key(id: &str) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    })
}

struct Rig {
    g: Arc<GovState>,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
    store: Arc<CoreStore>,
}

async fn rig() -> Rig {
    let store = crate::real_store::core().await;
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(&store), None, None)
            .await
            .expect("native Store constructs"),
    );
    Rig {
        g,
        cost: cost(),
        key: key(KEY),
        store,
    }
}

/// ledger_correction_cases:268, the REAL cold-path risk the designer names: a correction accepted
/// while the counts it corrects are still IN MEMORY (accrued, not yet in any committed batch;
/// the day's metering is in the Store). The correction must see them: it is applied, never
/// refused for counts it cannot see. Driven through `GovState::adjust_usage_exact_async`, the
/// shipped entry point (the cold path: `correct_usage_cold`). If the cold path reads the Store
/// alone, this test is RED: a finding against the switch, not a fixture fault.
#[tokio::test]
async fn a_correction_sees_the_counts_still_in_memory() {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let now = crate::store::now();
    let era = crate::rate_apply::effective_from_at(crate::store::now_ms());
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    r.g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        None,
        &BTreeMap::from([("widgets".to_string(), Count::from(100u64))]),
        now,
        RawRateEra::legacy(era),
    )
    .expect("accrued, in memory only");
    r.store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: KEY.into(),
            bucket: metering_bucket(now),
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: era,
            usage_units: BTreeMap::from([("widgets".to_string(), 100)]),
        })
        .await
        .expect("the day's metering");
    let delta = BTreeMap::from([("widgets".to_string(), Count::from_micros(-60_000_000))]);
    let correction = Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: era,
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &correction)
            .await
            .expect("the correction reads");
    assert_eq!(
        outcome,
        Ok(()),
        "a correction of counts still in memory is applied, never refused"
    );
}
