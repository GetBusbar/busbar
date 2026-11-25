// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A request a plane serves over the port is a billed unit (IF §12.4): it is admitted through the caller key's
//! budget chain, opens as a unit on the plane money (so `PortMoney`'s checkpoint and end post to it), and its
//! settlement closes it exactly once.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::records::VirtualKey;
use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED};

use super::{Admit, PortBilling};
use crate::config::groups::GroupCfg;
use crate::cost::CostBasis;
use crate::door::UnitKeyMint;
use crate::governance::{GovState, LimitBlocked};
use crate::plane_driver::port::PortSeat;
use crate::plane_driver::usage::{Ending, SessionUsage};
use crate::plane_driver::{EndPost, PlaneMoney, UnitEnd};
use crate::teller::{Ended, UnitCtx};

const NOW: u64 = 1_700_000_000;

struct Posted;
impl EndPost for Posted {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
    futures::executor::block_on(future)
}

struct Rig {
    billing: PortBilling,
    money: Arc<PlaneMoney>,
    cost: Arc<CostBasis>,
}

fn rig(groups: BTreeMap<String, GroupCfg>) -> Rig {
    let store = ready(crate::real_store::core());
    let gov = Arc::new(ready(GovState::new_with_core(store, None, None)).unwrap());
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &groups));
    let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
    let billing = PortBilling::new(
        Arc::clone(&money),
        gov,
        Arc::new(UnitKeyMint::default()),
        Arc::new(crate::plane_driver::CoreAudit),
    );
    Rig {
        billing,
        money,
        cost,
    }
}

fn key(group: Option<&str>) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: "k".into(),
        enabled: true,
        group: group.map(str::to_owned),
        ..Default::default()
    })
}

fn admit(r: &Rig, group: Option<&str>) -> Admit {
    let classes: Arc<[String]> = Arc::from(vec!["requests".to_string(), "tokens".to_string()]);
    Admit {
        lane: PortSeat::instance_lane("tools"),
        fee_units: super::declared_fee_units(&classes),
        classes,
        key: key(group),
        cost: Arc::clone(&r.cost),
        arrived: NOW,
    }
}

fn five_tokens() -> SessionUsage {
    let mut usage = SessionUsage::declaring(&["requests", "tokens"]);
    usage
        .answer(
            "tokens",
            UsageRec {
                amount: 5,
                scale: 0,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    usage
}

#[test]
fn an_admitted_request_opens_a_unit_on_the_money_and_its_settlement_closes_it_once() {
    let r = rig(BTreeMap::new());
    let unit = r.billing.open(admit(&r, None)).unwrap();
    assert_eq!(r.money.open_units(), 1);
    unit.money
        .ended(&unit.ctx, Ending::End, &five_tokens(), None);
    r.billing.settle(unit.ctx.key, super::end_of(200, true));
    assert_eq!(r.money.open_units(), 0, "the settlement closed the unit");
    r.billing.settle(unit.ctx.key, super::end_of(200, true));
    assert_eq!(r.money.open_units(), 0, "a second settlement is a no-op");
}

#[test]
fn a_cancelled_unit_is_closed_by_its_settlement_too() {
    let r = rig(BTreeMap::new());
    let unit = r.billing.open(admit(&r, None)).unwrap();
    unit.money
        .ended(&unit.ctx, Ending::Failed, &SessionUsage::default(), None);
    r.billing.settle(unit.ctx.key, super::end_of(502, true));
    assert_eq!(r.money.open_units(), 0);
}

#[test]
fn every_request_is_its_own_unit() {
    let r = rig(BTreeMap::new());
    let a = r.billing.open(admit(&r, None)).unwrap();
    let b = r.billing.open(admit(&r, None)).unwrap();
    assert_ne!(a.ctx.key, b.ctx.key);
    assert_eq!(r.money.open_units(), 2);
}

#[test]
fn pending_allocations_mint_distinct_units_without_opening_or_charging_money() {
    let r = rig(BTreeMap::new());
    let classes = admit(&r, None).classes;
    let first = r.billing.allocate(classes.clone());
    let second = r.billing.allocate(classes);
    assert_ne!(first.ctx.key, second.ctx.key);
    assert_eq!(r.money.open_units(), 0);
    let usage = ready(r.billing.gov.derived_bucket_usage_async(
        &r.cost,
        "k",
        crate::governance::WINDOW_TOTAL,
        true,
        NOW,
    ))
    .unwrap();
    assert_eq!(usage.requests, 0);
    assert_eq!(usage.spend_cents, 0);
    r.billing.settle(first.ctx.key, super::end_of(503, false));
    r.billing.settle(second.ctx.key, super::end_of(503, false));
    assert_eq!(r.money.open_units(), 0);
}

#[test]
fn a_frozen_group_refuses_the_request_before_any_unit_opens() {
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: false,
            ..GroupCfg::default()
        },
    )]);
    let r = rig(groups);
    let refused = r.billing.open(admit(&r, Some("g")));
    assert!(matches!(refused, Err(LimitBlocked::Disabled(_))));
    assert_eq!(r.money.open_units(), 0);
}

#[test]
fn the_unit_end_the_owner_settles_says_whether_anything_ran() {
    assert_eq!(
        super::end_of(200, true),
        UnitEnd {
            caller_status: 200,
            cut: false,
            refused_unspent: false
        }
    );
    assert_eq!(
        super::end_of(403, false),
        UnitEnd {
            caller_status: 403,
            cut: false,
            refused_unspent: true
        },
        "a refusal nothing ran under releases the request count"
    );
}

#[test]
fn a_native_child_uses_the_live_parent_admission_and_cannot_change_its_key() {
    let r = rig(BTreeMap::new());
    let parent = r.billing.open(admit(&r, None)).unwrap();
    let child = r
        .billing
        .child(
            parent.ctx.key,
            &key(None),
            &PortSeat::instance_lane("other"),
            Arc::from(["tokens".into()]),
        )
        .unwrap();
    assert_ne!(parent.ctx.key, child.ctx.key);
    assert_eq!(
        child.ctx.origin,
        busbar_contract::caps::OriginKind::Nested {
            parent: parent.ctx.key
        }
    );
    assert_eq!(r.money.open_units(), 2);
    let foreign = VirtualKey {
        id: "foreign".into(),
        ..(*key(None)).clone()
    };
    assert!(r
        .billing
        .child(
            parent.ctx.key,
            &foreign,
            &PortSeat::instance_lane("other"),
            Arc::from([])
        )
        .is_err());
    assert_eq!(r.money.open_units(), 2, "refusal must open nothing");
    r.billing.settle(parent.ctx.key, super::end_of(200, true));
    assert!(r
        .billing
        .child(
            parent.ctx.key,
            &key(None),
            &PortSeat::instance_lane("other"),
            Arc::from([])
        )
        .is_err());
    child
        .money
        .ended(&child.ctx, Ending::End, &five_tokens(), None);
    r.billing.settle(child.ctx.key, super::end_of(200, true));
    assert_eq!(
        r.money.open_units(),
        0,
        "the child owns settlement after its parent ends"
    );
}

#[test]
fn a_native_child_does_not_take_a_second_concurrency_hold() {
    use crate::config::groups::{LimitCfg, LimitMetric};
    let r = rig(BTreeMap::from([(
        "g".into(),
        GroupCfg {
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Concurrent,
                amount: 1,
                per: None,
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..GroupCfg::default()
        },
    )]));
    let parent = r.billing.open(admit(&r, Some("g"))).unwrap();
    assert!(r.billing.open(admit(&r, Some("g"))).is_err());
    let child = r
        .billing
        .child(
            parent.ctx.key,
            &key(Some("g")),
            &PortSeat::instance_lane("other"),
            Arc::from([]),
        )
        .unwrap();
    r.billing.settle(parent.ctx.key, super::end_of(200, true));
    assert!(
        r.billing.open(admit(&r, Some("g"))).is_err(),
        "child retains the original hold"
    );
    r.billing.settle(child.ctx.key, super::end_of(200, true));
    let next = r.billing.open(admit(&r, Some("g"))).unwrap();
    r.billing.settle(next.ctx.key, super::end_of(200, true));
}

/// ci/owed/cut-root/MONEY-OWED.tsv row
/// `a_child_nested_after_the_budget_is_spent_is_refused_and_charged_nothing`. On the old door a
/// child nested after the budget of its parent was spent answered 429 over_budget and was charged
/// nothing. `PortBilling::child` shared the admission of the parent and read no budget, so a
/// native child opened however far over budget its key was: red at a2bfc51020. The child now
/// reads the budget (`GovState::budget_spent`), which is the v1.5.5 rule and the default taken
/// until the owner rules; if he accepts the difference instead, the read and this test go.
#[test]
fn a_native_child_nested_after_the_budget_is_spent_is_refused_and_charged_nothing() {
    let (r, _gov, parent) = parent_with_its_budget_spent();

    let child = r.billing.child(
        parent.ctx.key,
        &key(Some("g")),
        &PortSeat::instance_lane("other"),
        Arc::from([]),
    );
    assert!(
        child.is_err(),
        "a child nested after its parent's budget is spent must be refused"
    );
    assert_eq!(r.money.open_units(), 1, "the refused child opened no money");
    r.billing.settle(parent.ctx.key, super::end_of(200, true));
    assert_eq!(r.money.open_units(), 0);
}

/// PROOF-083, the exact-money half of the test above: the refusal is the budget's own
/// (`OverBudget`, not a provenance refusal), and the group's spend in the parent's window is
/// exactly the one flat fee before the child is asked, after it is refused and after the parent
/// settles. The refused child counted no request and billed no usage: nothing, not a cent.
#[test]
fn a_native_child_nested_after_budget_is_spent_is_refused_over_budget_and_billed_exactly_nothing() {
    let (r, gov, parent) = parent_with_its_budget_spent();
    let spend = || {
        gov.budget_state(&r.cost, &key(Some("g")), NOW)
            .into_iter()
            .find(|b| b.budget_group.as_deref() == Some("g"))
            .expect("the group's budget bucket")
            .spend_micros_at_current_rate
    };
    let one_flat_fee = BUDGET_FEE_CENTS * busbar_kernel_ledger::cost::MICROS_PER_CENT;
    assert_eq!(
        spend(),
        one_flat_fee,
        "precondition: the window holds exactly the one flat fee"
    );
    let (entries, counts) = gov.pending_metering_totals();
    let requests = counts.requests;

    let child = r.billing.child(
        parent.ctx.key,
        &key(Some("g")),
        &PortSeat::instance_lane("other"),
        Arc::from([]),
    );
    assert!(
        matches!(child, Err(busbar_contract::caps::ReasonCode::OverBudget)),
        "a child nested after its parent's budget is spent is refused on that budget"
    );
    assert_eq!(
        spend(),
        one_flat_fee,
        "the refused child is charged nothing"
    );
    let (entries_after, counts_after) = gov.pending_metering_totals();
    assert_eq!(entries_after, entries, "the refused child metered nothing");
    assert_eq!(
        counts_after.requests, requests,
        "the refused child counted no request"
    );
    assert_eq!(r.money.open_units(), 1, "the refused child opened no money");

    r.billing.settle(parent.ctx.key, super::end_of(200, true));
    assert_eq!(r.money.open_units(), 0);
    assert_eq!(
        spend(),
        one_flat_fee,
        "after the parent settles the window still holds exactly the one flat fee"
    );
}

/// The group's whole budget is one flat fee: the first ordinary admission spends it exactly.
const BUDGET_FEE_CENTS: i64 = 5;

/// A parent admitted while its group had budget, after which one ordinary request of the same key
/// spent that whole budget (a plane request charges its fee on the plane's own fee lane, which
/// this card prices at nothing). Returns the rig, its governor and the live parent.
fn parent_with_its_budget_spent() -> (Rig, Arc<GovState>, super::Unit) {
    use crate::config::groups::{LimitCfg, LimitMetric, LimitWindow};
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount: 5,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..GroupCfg::default()
        },
    )]);
    let store = ready(crate::real_store::core());
    let gov = Arc::new(ready(GovState::new_with_core(store, None, None)).unwrap());
    let cost = Arc::new(CostBasis::resolve_parts(None, BUDGET_FEE_CENTS, &groups));
    let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
    let billing = PortBilling::new(
        Arc::clone(&money),
        Arc::clone(&gov),
        Arc::new(UnitKeyMint::default()),
        Arc::new(crate::plane_driver::CoreAudit),
    );
    let r = Rig {
        billing,
        money,
        cost,
    };

    // The parent is admitted while the group still has budget (a plane request charges its fee
    // on the plane's own fee lane, which this card prices at nothing).
    let parent = r.billing.open(admit(&r, Some("g"))).unwrap();
    // One ordinary request of the same key then spends the whole budget with its flat fee.
    let _spent = gov
        .try_admit(&r.cost, &key(Some("g")), "", NOW)
        .expect("the budget covers exactly one flat fee");
    assert!(
        matches!(
            r.billing.open(admit(&r, Some("g"))),
            Err(LimitBlocked::Limit {
                metric: "budget",
                ..
            })
        ),
        "precondition: the group's budget is spent, so a new request of this key is refused on \
         budget"
    );
    assert_eq!(r.money.open_units(), 1, "only the parent is open");
    (r, gov, parent)
}

/// R12-NARROW (reviewer 1, RULED 06:27 (3)): a request a seat opens ([`PortBilling::open`]) is
/// charged only the fee units its plane declares, never a zero-priced leg of one it does not, as
/// a mounted route is (75b52e72ec). A plane declaring `per_request` alone among its usage
/// classes, priced `per_request` 3 and no session fee: its unit's admission records the
/// `per_request` leg and no `per_session` leg.
#[test]
fn a_seat_declaring_only_per_request_opens_a_unit_with_no_per_session_leg() {
    use crate::config::groups::{LimitCfg, LimitMetric, LimitWindow};
    use crate::governance::WINDOW_TOTAL;
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees, PER_REQUEST, PER_SESSION};
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount: 1_000,
                per: Some(LimitWindow::Total),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..GroupCfg::default()
        },
    )]);
    let store = ready(crate::real_store::core());
    let gov = Arc::new(ready(GovState::new_with_core(store, None, None)).unwrap());
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &groups).with_plane_fees(
        &BTreeMap::from([(
            "tools".to_string(),
            PlaneFees {
                per_request: 3,
                per_session: 0,
            },
        )]),
    ));
    let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
    let billing = PortBilling::new(
        Arc::clone(&money),
        Arc::clone(&gov),
        Arc::new(UnitKeyMint::default()),
        Arc::new(crate::plane_driver::CoreAudit),
    );
    let classes: Arc<[String]> = Arc::from(vec![PER_REQUEST.to_string(), "tokens".to_string()]);

    let _unit = billing
        .open(Admit {
            lane: PortSeat::instance_lane("tools"),
            fee_units: super::declared_fee_units(&classes),
            classes,
            key: key(Some("g")),
            cost,
            arrived: NOW,
        })
        .expect("the request is admitted");

    let rows = ready(gov.bucket_lane_tokens_async("group:g@total", WINDOW_TOTAL, NOW)).unwrap();
    let fee_lane = plane_fee_lane("tools");
    let fee_row = rows
        .iter()
        .find(|(at, _)| *at == fee_lane)
        .map(|(_, units)| units)
        .expect("the plane's fee lane");
    assert_eq!(
        fee_row.get(PER_REQUEST),
        Some(&busbar_contract::count::Count::ONE),
        "the per_request leg is recorded"
    );
    assert!(
        !fee_row.contains_key(PER_SESSION),
        "no per_session leg on a plane that declares none: {fee_row:?}"
    );
}

/// PROOF-093-F rows 275-277, 281, 284-288, 345 (OWED-095 batch P095-20): `on_exhaust: downgrade`
/// and the routed unit that reaches no member, on the native route admission a port request takes
/// (`RequestAllocation::forward`, then `PlaneMoney::admit_existing`, then `PortBilling::settle`).
/// The seat `seat` walks section pools over its registrations `m1`..`m3`: `frontier` and `first`
/// over m1, `value` and `second` over m2, `third` over m3, and the member-granted `crew` over m2
/// and m3. Every request charges the seat's own fee of ten cents on its fee lane.
mod routed {
    use super::*;
    use crate::config::groups::{LimitCfg, LimitMetric, LimitWindow, OnExhaust};
    use crate::governance::WINDOW_TOTAL;
    use crate::host_services::{
        InvocationContext, KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute,
        ServingGeneration,
    };
    use crate::host_units::UnitRecord;
    use crate::plane_driver::port_egress::SeatMemberSet;
    use crate::plane_driver::request_admission::{
        AdmissionError, AdmittedRequest, RequestAllocation, RequestDomain, RequestRoutes,
        RequestWalk, SectionMemberSet,
    };
    use crate::plane_driver::{FeeRefund, NativeAdmissionError};
    use crate::upstreams::{ConfiguredUpstreams, UpstreamDef, UpstreamTls};
    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::records::ScopeRef;
    use busbar_contract::services::Caller;
    use busbar_contract::UnitKey;
    use busbar_kernel_ledger::cost::PlaneFees;

    /// The seat's per-request fee, cents.
    const FEE: i64 = 10;
    const SEP: char = '\u{1f}';

    struct NoChildren;
    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("a routed unit's admission nests nothing");
        }
    }

    fn registration(name: &str) -> Arc<UpstreamDef> {
        Arc::new(UpstreamDef {
            name: name.into(),
            resource: None,
            allow_private: false,
            insecure_transport: None,
            url: Some("https://upstream.example".into()),
            command: None,
            tls: UpstreamTls {
                pin_spki: vec![],
                client_identity: None,
                trust: None,
            },
            auth: None,
        })
    }

    fn routes() -> RequestRoutes {
        let upstreams = Arc::new(ConfiguredUpstreams::from_definitions(
            ["m1", "m2", "m3"]
                .into_iter()
                .map(registration)
                .map(|d| (d.name.clone(), d))
                .collect(),
        ));
        let seat = Arc::new(SeatMemberSet::of("seat", &upstreams).unwrap());
        let pool = |members: &[&str], member_granted: bool| SectionMemberSet {
            members: members.iter().map(|m| (*m).to_owned()).collect(),
            fallback: None,
            member_granted,
        };
        RequestRoutes::new("seat", Some(Arc::from("pool")), None, Some(seat))
            .unwrap()
            .with_registrations(upstreams)
            .unwrap()
            .with_section_member_sets(BTreeMap::from([
                ("frontier".to_owned(), pool(&["m1"], false)),
                ("value".to_owned(), pool(&["m2"], false)),
                ("first".to_owned(), pool(&["m1"], false)),
                ("second".to_owned(), pool(&["m2"], false)),
                ("third".to_owned(), pool(&["m3"], false)),
                ("crew".to_owned(), pool(&["m2", "m3"], true)),
            ]))
            .unwrap()
    }

    fn limit(metric: LimitMetric, amount: u64, pool: Option<&str>) -> LimitCfg {
        // Core's member set table is the plane's whose root term is `pools` (kind `pool`).
        crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
        LimitCfg {
            of: None,
            metric,
            amount,
            per: (metric != LimitMetric::Concurrent).then_some(LimitWindow::Total),
            scope: pool.map(|value| ScopeRef::of("pool", value)),
            on_exhaust: None,
            downgrade_to: None,
            on_exhaustion: None,
        }
    }

    /// A pool-scoped budget of `cents` on `pool` that downgrades to `to` when spent.
    fn downgrading(pool: &str, cents: u64, to: &str) -> LimitCfg {
        LimitCfg {
            on_exhaust: Some(OnExhaust::Downgrade),
            downgrade_to: Some(ScopeRef::of("pool", to)),
            on_exhaustion: None,
            ..limit(LimitMetric::Budget, cents, Some(pool))
        }
    }

    struct Book {
        gov: Arc<GovState>,
        cost: Arc<CostBasis>,
        money: Arc<PlaneMoney>,
        billing: PortBilling,
        routes: RequestRoutes,
    }

    fn book(limits: Vec<LimitCfg>) -> Book {
        let groups = BTreeMap::from([(
            "team".to_owned(),
            GroupCfg {
                limits,
                ..GroupCfg::default()
            },
        )]);
        let store = ready(crate::real_store::core());
        let gov = Arc::new(ready(GovState::new_with_core(store, None, None)).unwrap());
        let cost = Arc::new(CostBasis::resolve_parts(None, 0, &groups).with_plane_fees(
            &BTreeMap::from([(
                "seat".into(),
                PlaneFees {
                    per_request: FEE,
                    per_session: 0,
                },
            )]),
        ));
        let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
        let billing = PortBilling::new(
            Arc::clone(&money),
            Arc::clone(&gov),
            Arc::new(UnitKeyMint::default()),
            Arc::new(crate::plane_driver::CoreAudit),
        );
        Book {
            gov,
            cost,
            money,
            billing,
            routes: routes(),
        }
    }

    /// The pool grant of a key that may use every pool: `allowed_scopes` `pool: ["*"]`. Key access
    /// is deny by default (ARCH-DECISIONS 7), so a key that states no list reaches no pool.
    const EVERY_POOL: Option<&[&str]> = Some(&[crate::plane_grants::grant::ALL_ITEMS]);

    /// A key of group `team`; `scopes` = its `allowed_scopes` (pool kind), `None` = no list at
    /// all, which reaches nothing.
    fn team_key(scopes: Option<&[&str]>) -> Arc<VirtualKey> {
        Arc::new(VirtualKey {
            id: "k".into(),
            enabled: true,
            group: Some("team".into()),
            allowed_scopes: scopes
                .map(|names| names.iter().map(|n| ScopeRef::of("pool", *n)).collect()),
            ..Default::default()
        })
    }

    fn context(unit: u64, key: &Arc<VirtualKey>) -> (InvocationContext, NativeInvocationAdmission) {
        let core = Arc::new(KernelServices::new());
        let caller = Caller::for_test(Arc::from("seat"), KindCode::Plane);
        let lease = core.admit_native_invocation(&caller).unwrap();
        assert!(core.units().pre_admitted_for(
            unit,
            &caller,
            UnitRecord {
                principal: Some(Arc::clone(key)),
                depth: 0,
                delegate: None,
            }
        ));
        let generation = Arc::new(ServingGeneration::try_new(core, Arc::new(NoChildren)).unwrap());
        (
            InvocationContext::new(generation, caller, unit).unwrap(),
            lease,
        )
    }

    /// One unit's walk as the port resolves it, then its one admission.
    struct Charged {
        /// The walk resolution: `Err` = refused before any money.
        walked: Result<(), AdmissionError>,
        /// The domain, pool and walk members the unit was routed over.
        domain: Option<RequestDomain>,
        pool: Option<String>,
        members: Vec<String>,
        /// The pool a downgrade moved the walk to.
        downgraded: Option<String>,
        admitted: Option<Result<AdmittedRequest, NativeAdmissionError>>,
        _lease: NativeInvocationAdmission,
    }

    fn charge(b: &Book, key: &Arc<VirtualKey>, unit: u64, selector: &str) -> Charged {
        charge_as(b, key, unit, selector, false)
    }

    /// [`charge`], the unit's route charging no money unit when `counted`.
    fn charge_as(
        b: &Book,
        key: &Arc<VirtualKey>,
        unit: u64,
        selector: &str,
        counted: bool,
    ) -> Charged {
        let (ctx, lease) = context(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        let allocation = RequestAllocation::new(ctx, Arc::clone(&b.cost), NOW)
            .unwrap()
            .with_downgrades(b.billing.governance());
        let allocation = if counted {
            allocation.counted()
        } else {
            allocation
        };
        let receipt = match allocation.forward(&b.routes, &walk, Some(selector)) {
            Ok(receipt) => receipt,
            Err(error) => {
                return Charged {
                    walked: Err(error),
                    domain: None,
                    pool: None,
                    members: Vec::new(),
                    downgraded: None,
                    admitted: None,
                    _lease: lease,
                }
            }
        };
        let members = receipt
            .walk_key()
            .and_then(|walk| receipt.member_grants().get(walk))
            .map(|lanes| lanes.iter().map(|lane| lane.as_str().to_owned()).collect())
            .unwrap_or_default();
        let (domain, pool) = (receipt.domain().clone(), receipt.member_set().to_owned());
        let downgraded = receipt.downgraded().map(str::to_owned);
        let admitted = b.money.admit_existing(
            receipt.begin().unwrap(),
            Arc::from(Vec::<String>::new()),
            FeeRefund::PlaneFeeUnits(Arc::from(Vec::new())),
        );
        Charged {
            walked: Ok(()),
            domain: Some(domain),
            pool: Some(pool),
            members,
            downgraded,
            admitted: Some(admitted),
            _lease: lease,
        }
    }

    fn lanes(members: &[&str]) -> Vec<String> {
        members.iter().map(|m| format!("seat{SEP}{m}")).collect()
    }

    /// `(requests, spend cents)` of `bucket` in the total window.
    fn usage(b: &Book, bucket: &str) -> (u64, i64) {
        let u = ready(
            b.gov
                .derived_bucket_usage_async(&b.cost, bucket, WINDOW_TOTAL, true, NOW),
        )
        .unwrap();
        (u.requests, u.spend_cents)
    }

    fn pool_bucket(pool: &str) -> String {
        format!("group:team@total#pool:{pool}")
    }

    /// The model rows a bucket holds: `(lane, class, count)` for every nonzero count.
    fn rows(b: &Book, bucket: &str) -> Vec<(String, String)> {
        ready(b.gov.bucket_lane_tokens_async(bucket, WINDOW_TOTAL, NOW))
            .unwrap()
            .into_iter()
            .flat_map(|(lane, units)| {
                units
                    .into_iter()
                    .filter(|(_, count)| *count != busbar_contract::count::Count::ZERO)
                    .map(move |(class, _)| (lane.clone(), class))
            })
            .collect()
    }

    fn admitted(c: &Charged) -> &AdmittedRequest {
        match c.admitted.as_ref() {
            Some(Ok(request)) => request,
            Some(Err(error)) => panic!("the unit was refused: {error:?}"),
            None => panic!("the walk was refused: {:?}", c.walked),
        }
    }

    fn budget_refusal(c: &Charged) -> &LimitBlocked {
        match c.admitted.as_ref() {
            Some(Err(NativeAdmissionError::Blocked(blocked))) => &**blocked,
            Some(Ok(_)) => panic!("the unit was admitted"),
            Some(Err(error)) => panic!("refused, but not by a limit: {error:?}"),
            None => panic!("the walk was refused: {:?}", c.walked),
        }
    }

    /// Row 275: a unit over its pool's budget cap is re-admitted on the downgrade pool, walks only
    /// that pool's members, and its charge lands on that pool's buckets.
    #[test]
    fn an_exhausted_budget_re_pools_the_unit_through_its_downgrade_pool() {
        let b = book(vec![
            downgrading("frontier", 25, "value"),
            limit(LimitMetric::Budget, 1_000, Some("value")),
        ]);
        let key = team_key(EVERY_POOL);
        let mut held = Vec::new();
        for unit in 1..=2 {
            let c = charge(&b, &key, unit, "frontier");
            assert_eq!(
                admitted(&c).member_set(),
                format!("seat{SEP}frontier"),
                "unit {unit}"
            );
            assert_eq!(c.downgraded, None, "no downgrade while under the cap");
            assert_eq!(c.members, lanes(&["m1"]));
            held.push(c);
        }
        assert_eq!(usage(&b, &pool_bucket("frontier")), (2, 20));

        let c = charge(&b, &key, 3, "frontier");
        assert_eq!(
            c.downgraded.as_deref(),
            Some("value"),
            "downgraded, not refused"
        );
        assert_eq!(c.domain, Some(RequestDomain::Named("value".into())));
        assert_eq!(c.pool.as_deref(), Some(&*format!("seat{SEP}value")));
        assert_eq!(
            admitted(&c).member_set(),
            format!("seat{SEP}value"),
            "the charge landed on the downgrade pool"
        );
        assert_eq!(
            c.members,
            lanes(&["m2"]),
            "the walk follows the charge: only the downgrade pool's member"
        );
        assert_eq!(
            usage(&b, &pool_bucket("frontier")),
            (2, 20),
            "the exhausted pool is charged nothing more"
        );
        assert_eq!(
            usage(&b, &pool_bucket("value")),
            (1, FEE),
            "the downgrade pool's bucket carries the request and its fee"
        );
        assert_eq!(
            usage(&b, "k"),
            (3, 30),
            "the key's own bucket counts all three"
        );
        assert_eq!(b.money.open_units(), 3);
    }

    /// Row 276: a cyclic downgrade chain (first -> second -> third -> second) is walked until it
    /// comes back round and ends in the plain budget refusal naming the last pool walked; the
    /// refused unit opens no money and is charged nothing.
    #[test]
    fn a_downgrade_cycle_ends_in_the_plain_refusal_naming_the_last_pool_walked() {
        // A positive cap smaller than one ten-cent request is already exhausted; unlike zero it
        // is a valid configured budget.
        let b = book(vec![
            downgrading("first", 10, "second"),
            downgrading("second", 1, "third"),
            downgrading("third", 1, "second"),
        ]);
        let key = team_key(EVERY_POOL);
        let first = charge(&b, &key, 1, "first");
        assert_eq!(admitted(&first).member_set(), format!("seat{SEP}first"));
        assert_eq!(first.downgraded, None);

        let second = charge(&b, &key, 2, "first");
        let blocked = budget_refusal(&second);
        assert!(
            matches!(
                blocked,
                LimitBlocked::Limit { metric: "budget", scope: Some(pool), .. } if pool == "third"
            ),
            "the chain walked first -> second -> third before the revisit guard: {blocked:?}"
        );
        let (_, _, words, _) = crate::ingress::limit_refusal("", blocked);
        assert!(
            words.contains("scope 'pool:third'"),
            "the refusal names the last pool: {words}"
        );
        assert_eq!(b.money.open_units(), 1, "a refused unit opens no money");
        for pool in ["first", "second", "third"] {
            let expected = if pool == "first" { (1, FEE) } else { (0, 0) };
            assert_eq!(usage(&b, &pool_bucket(pool)), expected, "{pool}");
        }
        assert_eq!(usage(&b, "k"), (1, FEE), "the refused unit counted nothing");
    }

    /// Row 277: the key's grants judge the downgrade pool. A key that may use `frontier` only is
    /// never routed into `value`: its exhausted unit gets the plain budget refusal on frontier,
    /// its walk unchanged, and nothing is charged.
    #[test]
    fn a_downgrade_never_routes_a_key_into_a_pool_it_may_not_use() {
        let b = book(vec![downgrading("frontier", 25, "value")]);
        let key = team_key(Some(&["frontier"]));
        let mut held = Vec::new();
        for unit in 1..=2 {
            let c = charge(&b, &key, unit, "frontier");
            admitted(&c);
            held.push(c);
        }
        assert_eq!(
            charge(&b, &key, 9, "value").walked,
            Err(AdmissionError::Scope),
            "precondition: the key may not use value"
        );
        let c = charge(&b, &key, 3, "frontier");
        assert_eq!(c.downgraded, None, "a denied hop routes nowhere");
        assert_eq!(c.domain, Some(RequestDomain::Named("frontier".into())));
        assert_eq!(c.members, lanes(&["m1"]), "the route is unchanged");
        assert!(
            matches!(
                budget_refusal(&c),
                LimitBlocked::Limit { metric: "budget", scope: Some(pool), .. } if pool == "frontier"
            ),
            "the plain budget refusal, not a leaked pool"
        );
        assert_eq!(b.money.open_units(), 2);
        assert_eq!(usage(&b, &pool_bucket("frontier")), (2, 20));
        assert_eq!(
            usage(&b, "k"),
            (2, 20),
            "the refused unit is charged nothing"
        );
    }

    /// Row 285: a downgrade target with no member the key may reach (`crew` is member-granted and
    /// the key grants none of m2, m3; config refuses a pool with no members at all, so this is
    /// the native form of a memberless target) is never walked: the unit gets the plain budget
    /// refusal on its own pool, opens no money and is charged nothing.
    #[test]
    fn a_downgrade_into_a_pool_with_no_member_is_refused_uncharged() {
        let b = book(vec![downgrading("frontier", 25, "crew")]);
        let key = team_key(Some(&["frontier", "crew", "m1"]));
        assert_eq!(
            charge(&b, &key, 9, "crew").walked,
            Err(AdmissionError::Scope),
            "precondition: crew holds no member the key may reach"
        );
        let mut held = Vec::new();
        for unit in 1..=2 {
            let c = charge(&b, &key, unit, "frontier");
            admitted(&c);
            held.push(c);
        }
        let before = (usage(&b, &pool_bucket("frontier")), usage(&b, "k"));
        let c = charge(&b, &key, 3, "frontier");
        assert_eq!(
            c.downgraded, None,
            "never re-pooled into a pool with no member"
        );
        assert!(matches!(
            budget_refusal(&c),
            LimitBlocked::Limit { metric: "budget", scope: Some(pool), .. } if pool == "frontier"
        ));
        assert_eq!(b.money.open_units(), 2, "the refused unit opens no money");
        assert_eq!(
            (usage(&b, &pool_bucket("frontier")), usage(&b, "k")),
            before,
            "neither the exhausted pool nor the memberless target charged"
        );
        assert!(rows(&b, "k").iter().all(|(lane, _)| !lane.is_empty()));
    }

    /// Row 345: the downgraded unit's admission resolves its budget chain for its new route: the
    /// downgrade pool's own cap governs it (the exhausted pool's buckets are not charged), so when
    /// that cap is spent too the next unit is refused naming the downgrade pool.
    #[test]
    fn a_downgrade_rebuilds_the_budget_plan_for_its_new_route() {
        let b = book(vec![
            downgrading("frontier", 10, "value"),
            limit(LimitMetric::Budget, 10, Some("value")),
        ]);
        let key = team_key(EVERY_POOL);
        let on_frontier = charge(&b, &key, 1, "frontier");
        assert_eq!(
            admitted(&on_frontier).member_set(),
            format!("seat{SEP}frontier")
        );
        let on_value = charge(&b, &key, 2, "frontier");
        assert_eq!(on_value.downgraded.as_deref(), Some("value"));
        assert_eq!(admitted(&on_value).member_set(), format!("seat{SEP}value"));
        assert_eq!(
            (
                usage(&b, &pool_bucket("frontier")),
                usage(&b, &pool_bucket("value"))
            ),
            ((1, FEE), (1, FEE)),
            "the new route's plan charges the downgrade pool's bucket, not the exhausted one"
        );
        let spent = charge(&b, &key, 3, "frontier");
        assert_eq!(spent.downgraded.as_deref(), Some("value"));
        assert!(
            matches!(
                budget_refusal(&spent),
                LimitBlocked::Limit { metric: "budget", scope: Some(pool), .. } if pool == "value"
            ),
            "the downgrade pool's own cap refuses once spent"
        );
        assert_eq!(b.money.open_units(), 2);
        assert_eq!(usage(&b, &pool_bucket("frontier")), (1, FEE));
        assert_eq!(usage(&b, &pool_bucket("value")), (1, FEE));
    }

    /// DECIDE-ONCE 4/8 (XRAY-ROUND2 section 10 item 8): which limits apply is decided once per
    /// request. A book whose budgets declare no `on_exhaust: downgrade` has no up-front downgrade
    /// read in its pipeline (decided when the rates are resolved at config apply), so a unit's
    /// key chain is resolved exactly once, by its admission's plan, whether it is admitted or
    /// refused on the plain budget block. The refusal is unchanged: it names the pool and no
    /// downgrade.
    #[test]
    fn a_book_with_no_downgrade_resolves_each_units_chain_once() {
        use busbar_contract::stage_probe::{Derive, Scope};
        let b = book(vec![limit(LimitMetric::Budget, 25, Some("frontier"))]);
        let key = team_key(EVERY_POOL);
        let mut held = Vec::new();
        for unit in 1..=2 {
            let scope = Scope::open();
            let c = charge(&b, &key, unit, "frontier");
            assert_eq!(
                scope.count(Derive::ChainFor),
                1,
                "unit {unit}: one chain resolution per request, the admission's plan"
            );
            drop(scope);
            assert_eq!(c.downgraded, None);
            assert_eq!(
                admitted(&c).member_set(),
                format!("seat{SEP}frontier"),
                "unit {unit}"
            );
            held.push(c);
        }
        assert_eq!(usage(&b, &pool_bucket("frontier")), (2, 20));

        let scope = Scope::open();
        let refused = charge(&b, &key, 3, "frontier");
        assert_eq!(
            scope.count(Derive::ChainFor),
            1,
            "the refused unit also resolves its chain once: no up-front downgrade read"
        );
        drop(scope);
        assert_eq!(refused.downgraded, None);
        assert!(
            matches!(
                budget_refusal(&refused),
                LimitBlocked::Limit {
                    metric: "budget",
                    scope: Some(pool),
                    downgrade_to: None,
                    ..
                } if pool == "frontier"
            ),
            "the plain budget refusal naming the pool, no downgrade"
        );
        assert_eq!(usage(&b, &pool_bucket("frontier")), (2, 20));
        assert_eq!(b.money.open_units(), 2);
    }

    /// Row 281: a routed unit whose every member answered 503 (its far end dialled, the plane's
    /// refusal answered) is refused, counts its request, spends nothing (its fee is refunded) and
    /// leaves no lane row: nothing was served, so no member lane and no unpriced lane holds usage.
    #[test]
    fn exhausted_pool_walk_bills_under_a_member_lane() {
        use crate::plane_driver::MoneySeam as _;
        let b = book(vec![limit(LimitMetric::Budget, 1_000, Some("frontier"))]);
        let key = team_key(EVERY_POOL);
        let c = charge(&b, &key, 1, "frontier");
        let request = admitted(&c).clone();
        assert_eq!(
            usage(&b, "k"),
            (1, FEE),
            "admission counted the request and its fee"
        );
        let ctx = crate::teller::UnitCtx {
            call: busbar_contract::caps::CallId::UNBOUND,
            key: request.unit(),
            origin: busbar_contract::caps::OriginKind::Client,
            session: None,
            generation: crate::registry::Generation::FIRST,
            admin_listener: false,
            kernel_verb_only: false,
        };
        // Every member answered 503: the far end was dialled, nothing was served or reported.
        b.money.dialled(&ctx);
        b.billing
            .settle(request.unit(), super::super::end_of(503, false));
        assert_eq!(b.money.open_units(), 0, "the unit is settled");
        for bucket in ["k".to_owned(), pool_bucket("frontier")] {
            assert_eq!(
                usage(&b, &bucket),
                (1, 0),
                "{bucket}: the dialled unit counts its request and spends nothing"
            );
            assert_eq!(
                rows(&b, &bucket),
                Vec::<(String, String)>::new(),
                "{bucket}: no lane row"
            );
        }
    }

    /// Row 284: on the port, a unit routed to a pool with no member the key may reach is refused
    /// at its walk, before any money: its settlement finds nothing to settle (no request count, no
    /// fee, no lane row), and the next unit, routed over a pool with a member, still gets the one
    /// request and the one concurrency slot.
    #[test]
    fn a_routed_unit_with_no_member_is_refused_before_admission_charges() {
        let b = book(vec![
            limit(LimitMetric::Requests, 1, None),
            limit(LimitMetric::Concurrent, 1, None),
        ]);
        let key = team_key(Some(&["frontier", "crew", "m1"]));
        let empty = charge(&b, &key, 1, "crew");
        assert_eq!(
            empty.walked,
            Err(AdmissionError::Scope),
            "no member: refused at the walk"
        );
        assert!(matches!(
            crate::plane_driver::port_admission::forward_refused(AdmissionError::Scope),
            crate::plane_driver::port_session::SessionError::AdmissionRefused(refusal)
                if refusal.status == 403
        ));
        b.billing
            .settle(UnitKey::new(1), super::super::end_of(403, false));
        assert_eq!(b.money.open_units(), 0, "the refused unit opened no money");
        assert_eq!(usage(&b, "k"), (0, 0), "no request count, no fee");
        assert!(rows(&b, "k").is_empty(), "no lane row");

        let member = charge(&b, &key, 2, "frontier");
        assert_eq!(
            admitted(&member).member_set(),
            format!("seat{SEP}frontier"),
            "the sole request and concurrency slot are still free for a unit with a member"
        );
        assert_eq!(usage(&b, "k"), (1, FEE));
    }

    /// SESSION-SLOT-ORDER: a unit's `concurrent` slot is free at its settlement, in the same step,
    /// even while an owner of its answer (the delivery, a session's relay) still holds the
    /// admitted request. The slot is never freed earlier: while the unit is open the next unit of
    /// the same group is refused, so the cap is never exceeded.
    #[test]
    fn a_settled_unit_frees_its_concurrency_slot_while_its_request_is_still_held() {
        let b = book(vec![limit(LimitMetric::Concurrent, 1, None)]);
        let key = team_key(EVERY_POOL);
        let first = charge(&b, &key, 1, "frontier");
        let held = admitted(&first).clone();

        let second = charge(&b, &key, 2, "frontier");
        assert!(
            matches!(
                budget_refusal(&second),
                LimitBlocked::Limit {
                    metric: "concurrent",
                    ..
                }
            ),
            "the open unit holds the group's one slot"
        );

        b.billing
            .settle(held.unit(), super::super::end_of(200, true));
        assert_eq!(b.money.open_units(), 0, "the unit settled");
        let third = charge(&b, &key, 3, "frontier");
        assert_eq!(
            admitted(&third).member_set(),
            format!("seat{SEP}frontier"),
            "the settled unit's slot is free while its request is still held"
        );
        // The first unit's request is held to here.
        drop(held);
        b.billing
            .settle(admitted(&third).unit(), super::super::end_of(200, true));
    }

    /// Row 286: a child nested to a destination with no member its key may reach is refused at its
    /// walk: it opens no money and nothing accrues to its live parent.
    #[test]
    fn a_child_of_a_routed_unit_with_no_member_opens_no_money() {
        let b = book(vec![limit(LimitMetric::Budget, 1_000, None)]);
        let key = team_key(Some(&["frontier", "crew", "m1"]));
        let parent = charge(&b, &key, 1, "frontier");
        let parent_request = admitted(&parent);
        let before = (usage(&b, "k"), rows(&b, "k"));
        let child = charge(&b, &key, 2, "crew");
        assert_eq!(child.walked, Err(AdmissionError::Scope));
        assert!(
            child.admitted.is_none(),
            "no admission was asked for the child"
        );
        assert_eq!(b.money.open_units(), 1, "only the parent is open");
        assert!(parent_request.is_live(), "the parent is untouched");
        assert_eq!(
            (usage(&b, "k"), rows(&b, "k")),
            before,
            "nothing accrued to the parent"
        );
        b.billing
            .settle(parent_request.unit(), super::super::end_of(200, true));
        // The seat names no fee units, so its fee is refunded at settlement
        // (`FeeRefund::PlaneFeeUnits`): the parent ends with its one request and nothing spent,
        // and the refused child added neither.
        assert_eq!(usage(&b, "k"), (1, 0), "the parent's own request only");
    }

    /// Row 287 (opened_lane was deleted with the door): a routed unit is never billed under the
    /// empty lane. A unit routed to a pool with no member never opens money at all; a routed unit
    /// with a member opens under its seat's lane, never `""`.
    #[test]
    fn opened_lane_refuses_a_routed_unit_with_no_member() {
        let b = book(Vec::new());
        let key = team_key(Some(&["frontier", "crew", "m1"]));
        assert_eq!(
            charge(&b, &key, 1, "crew").walked,
            Err(AdmissionError::Scope)
        );
        assert!(
            b.money.usage(UnitKey::new(1)).is_none(),
            "no money under any lane"
        );
        let routed = charge(&b, &key, 2, "frontier");
        let (lane, _) = b
            .money
            .usage(admitted(&routed).unit())
            .expect("the routed unit is open");
        assert_eq!(
            lane,
            format!("seat{SEP}"),
            "the seat's own lane, never the empty one"
        );
    }

    /// Row 288 (a source rule over the deleted door_steps.rs): no defaulted lane reaches a money
    /// opener. Each native opener (a routed admission, an instance admission, a child) opens its
    /// unit under a lane qualified by its plane instance, never `""`.
    #[test]
    fn money_openers_take_no_default_lane() {
        let b = book(Vec::new());
        let key = team_key(EVERY_POOL);
        // The routed unit's number is outside the billing mint's first keys, as in production,
        // where every unit number comes from that one mint.
        let routed = charge(&b, &key, 9_001, "frontier");
        let opened = b
            .billing
            .open(Admit {
                lane: PortSeat::instance_lane("tools"),
                fee_units: crate::plane_driver::port_billing::declared_fee_units(&[]),
                classes: Arc::from(Vec::<String>::new()),
                key: Arc::clone(&key),
                cost: Arc::clone(&b.cost),
                arrived: NOW,
            })
            .unwrap();
        let child = b
            .billing
            .child(
                opened.ctx.key,
                &key,
                &PortSeat::instance_lane("other"),
                Arc::from([]),
            )
            .unwrap();
        for (unit, expected) in [
            (admitted(&routed).unit(), format!("seat{SEP}")),
            (opened.ctx.key, format!("tools{SEP}")),
            (child.ctx.key, format!("other{SEP}")),
        ] {
            let (lane, _) = b.money.usage(unit).expect("the unit is open");
            assert!(!lane.is_empty(), "no opener takes the empty lane");
            assert_eq!(lane, expected);
        }
    }

    /// Deny by default (ARCH-DECISIONS 7) on the money path: a key that states no grant list is
    /// refused at its walk, opens no money and is charged nothing; the same key granted every pool
    /// is admitted and charged its one request and fee.
    #[test]
    fn a_key_with_no_grant_list_is_refused_at_the_walk_and_charged_nothing() {
        let b = book(vec![limit(LimitMetric::Budget, 1_000, Some("frontier"))]);
        let unlisted = team_key(None);
        assert_eq!(
            charge(&b, &unlisted, 1, "frontier").walked,
            Err(AdmissionError::Scope),
            "no list reaches no pool"
        );
        assert_eq!(b.money.open_units(), 0, "the refused unit opened no money");
        assert_eq!(usage(&b, "k"), (0, 0), "no request count, no fee");
        assert_eq!(usage(&b, &pool_bucket("frontier")), (0, 0));

        let granted = charge(&b, &team_key(EVERY_POOL), 2, "frontier");
        assert_eq!(
            admitted(&granted).member_set(),
            format!("seat{SEP}frontier")
        );
        assert_eq!(usage(&b, "k"), (1, FEE));
        assert_eq!(usage(&b, &pool_bucket("frontier")), (1, FEE));
    }

    /// A counted unit (its route charges no money unit) is still judged by the group's request
    /// limit: the first is admitted and counted, the second is refused on the limit.
    #[test]
    fn a_counted_unit_is_still_refused_by_a_request_limit() {
        let b = book(vec![limit(LimitMetric::Requests, 1, None)]);
        let key = team_key(EVERY_POOL);
        let first = charge_as(&b, &key, 1, "frontier", true);
        admitted(&first);
        let second = charge_as(&b, &key, 2, "frontier", true);
        assert!(
            matches!(budget_refusal(&second), LimitBlocked::Limit { .. }),
            "a counted unit is refused by the request limit"
        );
        assert_eq!(
            usage(&b, "k").0,
            1,
            "only the first counted unit was counted"
        );
    }
}
