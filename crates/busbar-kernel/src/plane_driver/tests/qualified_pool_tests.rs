// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::governance::{LimitBlocked, WINDOW_TOTAL};
use crate::persistence::facade::CoreStore;
fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
    futures::executor::block_on(future)
}
use crate::registry::Generation;
use busbar_contract::caps::OriginKind;
use busbar_contract::measurement::UNITS_REPORTED;
use busbar_contract::plane::codes::CANCEL_OK_PARTIAL;
use busbar_contract::records::ScopeRef;
use busbar_kernel_ledger::cost::{PlaneFees, UnitRate};

const NOW: u64 = 1_700_000_000;
const A: &str = "group:g@total#pool:tier-a";
const B: &str = "group:g@total#pool:tier-b";
const ROOT: &str = "group:root@total";

struct Posted;
impl EndPost for Posted {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

struct Rig {
    store: Arc<CoreStore>,
    gov: Arc<GovState>,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
    money: PlaneMoney,
}

fn rig() -> Rig {
    // The `tp` plane declares the same sum the fixture plane does, so its lanes count toward it as
    // the bare lanes do (core derives no sum of its own).
    crate::governance::units::install_unit_sums(vec![crate::test_hooks::fixture_unit_sum(
        "tp", false,
    )])
    .expect("the tp plane's sum installs");
    // Core's member set table is the plane's whose root term is `pools` (kind `pool`).
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let limit = |amount, pool: Option<&str>| LimitCfg {
        of: None,
        metric: LimitMetric::Budget,
        amount,
        per: Some(LimitWindow::Total),
        scope: pool.map(|value| ScopeRef::of("pool", value)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    let groups = BTreeMap::from([
        (
            "g".into(),
            GroupCfg {
                parent: Some("root".into()),
                limits: vec![limit(10, Some("tier-a")), limit(2, Some("tier-b"))],
                ..Default::default()
            },
        ),
        (
            "root".into(),
            GroupCfg {
                limits: vec![limit(1_000, None)],
                ..Default::default()
            },
        ),
    ]);
    let rate = || {
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
            (
                "bytes",
                UnitRate::from_whole_micros(2).unwrap().nanos_per_unit(),
            ),
        ])
    };
    let card = BTreeMap::from([
        ("m".into(), rate()),
        ("tp\u{1f}m".into(), rate()),
        ("tp\u{1f}fallback".into(), rate()),
    ]);
    let cost = Arc::new(
        CostBasis::resolve_parts(Some(&card), 2, &groups).with_plane_fees(&BTreeMap::from([(
            "tp".into(),
            PlaneFees {
                per_request: 2,
                per_session: 0,
            },
        )])),
    );
    let store = ready(crate::real_store::core());
    let gov = Arc::new(ready(GovState::new_with_core(store.clone(), None, None)).unwrap());
    let key = Arc::new(VirtualKey {
        id: "k".into(),
        enabled: true,
        group: Some("g".into()),
        ..Default::default()
    });
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted));
    Rig {
        store,
        gov,
        cost,
        key,
        money,
    }
}

fn units(input: u64, bytes: u64) -> BTreeMap<String, u64> {
    BTreeMap::from([("input".into(), input), ("bytes".into(), bytes)])
}

fn counts(r: &Rig, bucket: &str, lane: &str) -> BTreeMap<String, u64> {
    ready(r.gov.bucket_lane_tokens_async(bucket, WINDOW_TOTAL, NOW))
        .unwrap()
        .into_iter()
        .find(|(model, _)| model == lane)
        .map(|(_, units)| {
            units
                .into_iter()
                .map(|(class, count)| {
                    (class, count.whole_u64().expect("whole-count scope fixture"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn usage(r: &Rig, bucket: &str) -> (u64, i64) {
    let u = ready(
        r.gov
            .derived_bucket_usage_async(&r.cost, bucket, WINDOW_TOTAL, true, NOW),
    )
    .unwrap();
    (u.requests, u.spend_cents)
}

#[test]
fn admitted_qualified_pool_accrues_and_refunds_the_same_scope_as_a_bare_pool() {
    for (pool, lane) in [("tier-a", "m"), ("tp\u{1f}tier-a", "tp\u{1f}m")] {
        let r = rig();
        // THE COLD COMMIT (FX-B8; was `flush_budgets`, a no-op since the switch): this thread's
        // tails, committed by the money writer as node 1's rows, on a runtime of its own.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime for the cold commit");
        let mut cold = rt.block_on(crate::governance::cold_commit::ColdNode::open(&r.store, 1));
        let grant = r.gov.try_admit(&r.cost, &r.key, pool, NOW).unwrap();
        for bucket in ["k", A, ROOT] {
            assert_eq!(usage(&r, bucket), (1, 2), "{pool}: admission fee");
        }
        r.gov.record_usage_served(
            &r.cost,
            &r.key,
            pool,
            lane,
            Some("provider"),
            &units(10_000, 3),
            NOW,
        );
        for bucket in ["k", A, ROOT] {
            assert_eq!(
                counts(&r, bucket, lane),
                units(10_000, 3),
                "{pool}: raw classes"
            );

            assert_eq!(usage(&r, bucket), (1, 3), "{pool}: served spend");
            let state = r
                .gov
                .budget_state(&r.cost, &r.key, NOW)
                .into_iter()
                .find(|b| b.bucket_id == bucket)
                .unwrap();
            assert_eq!(state.spend_micros_at_current_rate, 30_006);
            assert_eq!(
                ready(
                    r.gov
                        .derived_bucket_usage_async(&r.cost, bucket, WINDOW_TOTAL, true, NOW)
                )
                .unwrap()
                .unit_count("tokens"),
                10_000
            );
        }
        assert_eq!(usage(&r, B), (0, 0), "another pool's bucket is untouched");
        assert!(ready(r.gov.bucket_lane_tokens_async(B, WINDOW_TOTAL, NOW))
            .unwrap()
            .is_empty());
        r.gov.refund_charge(grant.charge());
        for bucket in ["k", A, ROOT] {
            assert_eq!(
                usage(&r, bucket),
                (1, 1),
                "refund preserves the admission count"
            );
            assert_eq!(
                counts(&r, bucket, lane),
                units(10_000, 3),
                "refund preserves usage"
            );
            assert_eq!(
                counts(&r, bucket, "tp\u{1f}")
                    .get("per_request")
                    .copied()
                    .unwrap_or(0),
                0
            );
        }
        // The admission ends: its charge's one tail, after the refund's.
        drop(grant);
        rt.block_on(cold.commit());
        for bucket in ["k", A, ROOT] {
            let row = rt.block_on(crate::governance::cold_commit::stored(&r.store, bucket, 0));
            assert_eq!((row.requests, row.billable_requests), (1, 0));
            let held = row
                .lanes
                .iter()
                .find(|m| m.lane == lane)
                .expect("stored serving lane");
            assert_eq!(held.scale, 6);
            assert_eq!(
                held.usage_units,
                units(10_000_000_000, 3_000_000)
                    .into_iter()
                    .map(|(unit, count)| (unit, i128::from(count)))
                    .collect()
            );
            if lane.contains('\u{1f}') {
                assert!(
                    row.lanes.iter().all(|m| m.lane != "m"),
                    "plane identity survives flush"
                );
            }
        }
    }
}

fn ctx() -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(1),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

fn report(input: u64) -> [UnitCount; 3] {
    [
        UnitCount {
            class: 0,
            source: UNITS_REPORTED,
            amount: input,
        },
        UnitCount {
            class: 1,
            source: UNITS_REPORTED,
            amount: 3,
        },
        UnitCount {
            class: 2,
            source: UNITS_REPORTED,
            amount: 1,
        },
    ]
}

/// M10 B2b (designer 1A-switch RULING 20:29: the cold path owns it): what the checkpoint just
/// taken handed on. A held session's accepted report publishes its delta (`input`, `bytes`: whole
/// units) in exactly ONE tail-only Running tail, on every bucket of its chain; a request unit
/// publishes nothing before its end. The tail it took is answered: the capture shares this
/// thread's kept tails with the rig's cold commit (`ColdNode`), so what the check takes is never
/// committed unless the caller hands it back.
fn published(
    capture: &crate::governance::batch::seam::Capture,
    session: bool,
    input: u64,
    bytes: u64,
) -> Option<crate::governance::batch::MoneyTail> {
    use crate::governance::batch::seam::{Built, TailEvent};
    let built = capture.take();
    if !session {
        assert!(
            built.is_empty(),
            "a request unit's report publishes nothing"
        );
        return None;
    }
    assert_eq!(built.len(), 1, "one tail per accepted report: {built:?}");
    let Built { event, tail } = built.into_iter().next().expect("one tail");
    assert_eq!(
        event,
        TailEvent::Running { unit: 1 },
        "tail-only, the session's"
    );
    let tail = tail.expect("the tail was built");
    let mut delta = std::collections::BTreeMap::new();
    for (class, n) in [("input", input), ("bytes", bytes)] {
        if n != 0 {
            delta.insert(class.to_string(), i128::from(n) * 1_000_000);
        }
    }
    let stated = crate::governance::batch::build::unit_counts(&tail);
    assert!(!stated.is_empty(), "the report's delta on its chain");
    for (cell, units) in stated {
        assert_eq!(units, delta, "the report's delta on {cell:?}");
    }
    Some(tail)
}

fn scoped_headroom(session: bool, pool: &str, lane: &str, other: &str) {
    let r = rig();
    // THE COLD COMMIT (FX-B8; was `flush_metering`, a no-op since the switch): this thread's
    // tails, committed by the money writer as node 1's rows, on a runtime of its own.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime for the cold commit");
    let mut cold = rt.block_on(crate::governance::cold_commit::ColdNode::open(&r.store, 1));

    let _prior = r.gov.try_admit(&r.cost, &r.key, pool, NOW).unwrap();
    r.gov.record_usage_served(
        &r.cost,
        &r.key,
        pool,
        lane,
        Some("provider"),
        &units(10_000, 3),
        NOW,
    );
    let _other = r.gov.try_admit(&r.cost, &r.key, other, NOW).unwrap();
    assert_eq!(usage(&r, B), (1, 2));
    let grant = r.gov.try_admit(&r.cost, &r.key, pool, NOW).unwrap();
    r.money.open(
        ctx().key,
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: pool.into(),
            lane: lane.into(),
            classes: Arc::from(vec!["input".into(), "bytes".into(), "per_request".into()]),
            arrived: NOW,
            fee: FeeRefund::PlaneFeeUnits(Arc::from(vec![2])),
            charge: grant.charge().clone(),
        },
    );
    if session {
        assert_eq!(r.money.session_opened(&ctx()), Ok(()));
    }

    let serving = if lane == "m" { "m" } else { "tp\u{1f}fallback" };
    r.money.served(&ctx(), serving, "provider");
    assert_eq!(
        r.money.serving(ctx().key, str::to_owned).as_deref(),
        Some(serving)
    );

    // What each checkpoint hands on. The prior usage above was a tail of its own: committed
    // first, since a new capture starts this thread's kept tails afresh.
    rt.block_on(cold.commit());
    let capture = crate::governance::batch::seam::capture();
    let mut ran = Vec::new();
    assert_eq!(
        r.money.checkpoint(&ctx(), &report(49_987)),
        Checkpoint::Continue,
        "the unrelated, depleted tier-b scope must not cut tier-a"
    );
    ran.extend(published(&capture, session, 49_987, 3));
    // SESSION-BUDGET-CUT: the checkpoint that dries tier-a's own remaining 49,994 micros cuts a live
    // session; a request unit finishes (W2f), its spend still billed once below.
    assert_eq!(
        r.money.checkpoint(&ctx(), &report(49_988)),
        if session {
            Checkpoint::Cut
        } else {
            Checkpoint::Continue
        },
        "tier-a's own remaining 49,994 micros cut a live session (session: {session})"
    );
    // The cut report was taken: a session publishes it too (input 1 more, bytes unchanged).
    ran.extend(published(&capture, session, 1, 0));
    assert_eq!(
        counts(&r, A, serving).get("input").copied().unwrap_or(0),
        match (session, serving == lane) {
            (false, true) => 10_000,
            (false, false) => 0,
            (true, true) => 59_988,
            (true, false) => 49_988,
        },
        "a request unit's checkpoints never accrue; a held session's accepted reports are in the \
         cells at once (B2b: 49,988 published on the serving lane, beside the prior 10,000 when \
         it is the same lane)"
    );
    r.money.cancelled(
        &ctx(),
        &CancelBill {
            cause: ReasonCode::OverBudget,
            disposition: CANCEL_OK_PARTIAL,
            far_end_answered: true,
            streamed: true,
            billed: if session {
                vec![]
            } else {
                vec![
                    (0, busbar_contract::Count::from(49_988u64)),
                    (1, busbar_contract::Count::from(3u64)),
                ]
            },
            unread: None,
        },
    );
    if session {
        r.money.session_ended(&ctx());
        r.money.session_ended(&ctx());
    }
    r.money.settle_end(ctx().key, 200);
    r.money.settle_end(ctx().key, 200);
    assert_eq!(r.money.open_units(), 0);
    for bucket in ["k", A, ROOT] {
        let expected = if serving == lane {
            units(59_988, 6)
        } else {
            units(49_988, 3)
        };
        assert_eq!(
            counts(&r, bucket, serving),
            expected,
            "one final accrual per unit"
        );
        if serving != lane {
            assert_eq!(counts(&r, bucket, lane), units(10_000, 3));
        }
    }
    assert_eq!(usage(&r, A), (2, 10));
    assert!(
        matches!(
            r.gov.try_admit(&r.cost, &r.key, pool, NOW),
            Err(LimitBlocked::Limit { metric: "budget", scope: Some(blocked), .. }) if blocked == "tier-a"
        ),
        "the served scope's cap must also block the next admission"
    );
    assert_eq!(usage(&r, A), (2, 10), "a blocked admission charges nothing");
    assert_eq!(usage(&r, B), (1, 2));
    assert!(counts(&r, B, serving).is_empty());
    for bucket in ["k", ROOT] {
        assert_eq!(
            usage(&r, bucket),
            (3, 12),
            "unscoped ancestors keep all three requests"
        );
    }
    if pool.contains('\u{1f}') {
        assert_eq!(counts(&r, A, "tp\u{1f}")["per_request"], 2);
        assert_eq!(counts(&r, B, "tp\u{1f}")["per_request"], 1);
        // The running tails the checks took go back to the commit, beside the end's tail.
        for tail in ran {
            crate::governance::batch::seam::add_held(Ok(tail));
        }
        rt.block_on(cold.commit());
        let rows = ready(
            r.gov
                .metering_for_async(crate::governance::metering_bucket(NOW)),
        )
        .unwrap();
        let row = rows
            .iter()
            .find(|row| row.lane == serving)
            .expect("served plane row, under its whole lane");
        assert_eq!((row.provider.as_str(), row.requests), ("provider", 1));
        assert_eq!(row.scale, 6);
        assert_eq!(
            row.usage_units,
            units(49_988_000_000, 3_000_000)
                .into_iter()
                .map(|(unit, count)| (unit, i128::from(count)))
                .collect()
        );
        // A served plane row keeps the provider that served it. R12-FILED-REQ: the one row filed
        // under the plane key is its fee-lane row (lane ""), carrying the one `per_request` the
        // admission kept (reported; its unreported `per_session` was given back), and no request.
        let under_plane: Vec<_> = rows.iter().filter(|row| row.provider == "tp").collect();
        assert_eq!(under_plane.len(), 1, "{rows:?}");
        assert_eq!(
            (under_plane[0].lane.as_str(), under_plane[0].requests),
            ("", 0),
            "{rows:?}"
        );
        assert_eq!(
            under_plane[0].usage_units,
            BTreeMap::from([("per_request".to_string(), 1_000_000i128)]),
            "{rows:?}"
        );
    }
}

#[test]
fn a_qualified_pool_route_cuts_at_its_scoped_headroom_and_bills_once() {
    scoped_headroom(false, "tp\u{1f}tier-a", "tp\u{1f}m", "tp\u{1f}tier-b");
}

#[test]
fn a_qualified_pool_session_cuts_at_its_scoped_headroom_and_bills_once() {
    scoped_headroom(true, "tp\u{1f}tier-a", "tp\u{1f}m", "tp\u{1f}tier-b");
}

#[test]
fn the_bare_plane_keeps_the_same_scoped_headroom_and_counts() {
    for session in [false, true] {
        scoped_headroom(session, "tier-a", "m", "tier-b");
    }
}
