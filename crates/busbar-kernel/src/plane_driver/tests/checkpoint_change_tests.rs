// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SP-M2: an unchanged piece still asks the shared budget whether the stream must be cut.

use busbar_contract::caps::OriginKind;
use busbar_contract::measurement::UNITS_REPORTED;
use busbar_contract::records::VirtualKey;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};

use crate::registry::Generation;

const NOW: u64 = 1_700_000_000;

fn ctx(key: u64) -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(key),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

fn card_cost(budget_cents: Option<u64>) -> Arc<CostBasis> {
    let limits = budget_cents
        .map(|amount| {
            vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }]
        })
        .unwrap_or_default();
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    let card = BTreeMap::from([(
        "m".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ]),
    )]);
    Arc::new(CostBasis::resolve_parts(Some(&card), 0, &groups))
}

fn unit(cost: &Arc<CostBasis>) -> UnitMoney {
    UnitMoney {
        key: Arc::new(VirtualKey {
            id: "k".into(),
            generation_hash: "h:k".into(),
            name: "k".into(),
            enabled: true,
            group: Some("g".into()),
            revision: 1,
            ..Default::default()
        }),
        cost: Arc::clone(cost),
        member_set: Default::default(),
        lane: "m".into(),
        classes: Arc::from(vec!["input".to_string(), "output".to_string()]),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    }
}

fn reported(amount: u64) -> [UnitCount; 1] {
    [UnitCount {
        class: 0,
        source: UNITS_REPORTED,
        amount,
    }]
}

struct Quiet;
impl EndPost for Quiet {
    fn checkpoint_facts(&self, _key: busbar_contract::caps::UnitKey, out: &mut Vec<u8>) -> bool {
        // Root audit facts are opaque to the kernel; supply a capture for signed custody.
        out.extend_from_slice(b"{}");
        true
    }
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

async fn governor() -> Arc<GovState> {
    Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("the real store opens governance"),
    )
}

/// A one-cent budget shared by two units: the second unit's settlement drains it, and the first
/// unit's next unchanged piece is still cut mid-session. (The staged-on-change half of this test,
/// `checkpoint_staged_on_change_only`, went with the running unit checkpoint custody: DEL6 D2.)
#[tokio::test]
async fn an_unchanged_piece_is_still_cut_once_another_unit_drains_the_shared_budget() {
    let cost = card_cost(Some(1));
    let money = PlaneMoney::new(governor().await, Arc::new(Quiet));
    money.open(UnitKey::new(1), unit(&cost));
    money.open(UnitKey::new(2), unit(&cost));
    assert_eq!(money.session_opened(&ctx(1)), Ok(()));
    for frame in 0..10u32 {
        assert_eq!(
            money.checkpoint(&ctx(1), &reported(100)),
            Checkpoint::Continue,
            "frame {frame} is within the budget"
        );
    }
    assert_eq!(
        money.checkpoint(&ctx(2), &reported(9_950)),
        Checkpoint::Continue
    );
    money.settle_end(UnitKey::new(2), 200);
    assert_eq!(
        money.checkpoint(&ctx(1), &reported(100)),
        Checkpoint::Cut,
        "an unchanged piece still cuts once another unit drained the shared budget"
    );
}
