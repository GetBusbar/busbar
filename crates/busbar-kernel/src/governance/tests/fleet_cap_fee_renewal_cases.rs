// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R10-GRANT: THE TICK RENEWS A LEASE FOR THE FEE ITS ADMISSIONS PAY ([`Lease::fee`]).
//!
//! The cold path's admission spends only credit the tick renewed into the lease. The tick once
//! renewed every lease for a fee of ONE minor unit: a bucket whose admissions pay a fee of
//! several units was granted one unit, admission (which needs the whole fee) refused, and the next
//! renewal, seeing the one unit granted and nothing used, asked for nothing again. Every
//! fee-priced call on a capped bucket was refused for good on a durable store (CI 40767,
//! `e2e_money_promised`: left 0, right 3).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::VirtualKey;
use crate::persistence::facade::CoreStore;

/// The flat per-request fee, in minor units: more than the one unit the tick once assumed.
const FEE: i64 = 5;
/// The admissions the budget allows.
const K: u64 = 3;
const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet-fee-renewal";

/// Group `fleet-fee-renewal` with a daily budget of exactly `K` fees, each request paying `FEE`.
fn rates() -> CostBasis {
    let groups = BTreeMap::from([(
        String::from(GROUP),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount: K * FEE.unsigned_abs(),
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, FEE, &groups)
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: String::from(id),
        generation_hash: String::from("h:") + id,
        name: String::from(id),
        enabled: true,
        group: Some(String::from(GROUP)),
        revision: 1,
        ..Default::default()
    }
}

async fn node(store: &Arc<CoreStore>) -> GovState {
    let node = GovState::new_with_core(store.clone(), None, None)
        .await
        .expect("native Store constructs");
    node.enable_fleet_caps();
    node
}

/// One admission on the cold path: the lease opened in memory (no store call), admission spending
/// only credit the node holds.
fn admit_held(node: &GovState, cm: &CostBasis, key: &VirtualKey) -> bool {
    node.open_fleet_leases(cm, key, NOW);
    node.try_admit(cm, key, "", NOW).is_ok()
}

/// One node, ticking between bursts as the running engine does: its fee-priced admissions reach
/// the budget exactly (K of them), never fewer (a lease renewed for a fee smaller than the one
/// admission needs admits none, and never asks again) and never more. RED before R10-GRANT: the
/// tick renewed for one minor unit and the node admitted 0.
#[tokio::test]
async fn the_tick_renews_a_lease_for_the_fee_its_admissions_pay() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates();
    let k = key("vk_fleet_fee_renewal");

    let mut admitted = 0;
    for _ in 0..4 * K {
        while admitted <= K && admit_held(&a, &cm, &k) {
            admitted += 1;
        }
        a.renew_fleet_grants(&cm, NOW)
            .await
            .expect("the tick's renewal settles");
    }
    assert_eq!(
        admitted, K,
        "a budget of K fees admits exactly K fee-priced calls across ticks"
    );
    let fee = a
        .fleet
        .leases()
        .values()
        .next()
        .map(|lease| lease.fee)
        .expect("the node holds a lease");
    assert_eq!(
        fee, FEE,
        "the lease is renewed for the fee its admissions pay"
    );
}
