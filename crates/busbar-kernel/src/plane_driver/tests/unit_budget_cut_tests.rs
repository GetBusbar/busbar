// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIVE CUT OF A BUDGET ON ANY UNIT (design c3): a live session unit on a hard budget of a
//! unit (`{ budget: N, of: <unit> }`) is cut at the checkpoint whose usage of the unit reaches the
//! count that budget has left, exactly as a dry money budget cuts it (SESSION-BUDGET-CUT); with
//! `on_exhaustion: finish` it runs on and the overshoot is recorded against the limit. A request
//! unit finishes (W2f). The money cut tests in `money_tests.rs` pin the money half unchanged.

use std::collections::BTreeMap;

use busbar_contract::caps::OriginKind;
use busbar_contract::measurement::UNITS_REPORTED;
use busbar_contract::records::VirtualKey;
use busbar_kernel_ledger::cost::{UnitRate, PLANE_LANE_SEP};

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg};
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::registry::Generation;

/// The plane that declares the fixture sum: a name no other test uses.
const PLANE: &str = "blive-unit-cut-own";
/// A plane that ledgers classes of the same names but declares no sum.
const OTHER_PLANE: &str = "blive-unit-cut-other";
const SUM: &str = "widget_points";
/// The fixture plane's classes, in its tail's order: a [`UnitCount::class`] indexes them.
const WIDGETS: u32 = 0;
const GADGETS: u32 = 1;
/// 2023-11-14 22:13:20 UTC: mid-month.
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: PLANE.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

fn lane(plane: &str) -> String {
    format!("{plane}{PLANE_LANE_SEP}line-1")
}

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

/// Group `g` with `limits` (one limit map each, through the config grammar), over a `rate_card` that
/// prices both planes' classes at one micro each, so the money figures stay derivable.
fn rates(limits: &[String]) -> Arc<CostBasis> {
    install_fixture();
    let prices = BTreeMap::from([(lane(PLANE), rate()), (lane(OTHER_PLANE), rate())]);
    Arc::new(CostBasis::resolve_parts(Some(&prices), 0, &groups(limits)))
}

/// Group `g` with `limits` over a `rate_card` on which the fixture plane's lane names NO price: only
/// another lane of the same plane is priced, so the plane's card is present and `lane(PLANE)` is
/// unpriced (a refusal, never a silent zero). LOCKED RULE 4: an unpriced unit costs nothing and
/// can still be limited and budgeted by count.
fn unpriced_rates(limits: &[String]) -> Arc<CostBasis> {
    install_fixture();
    let prices = BTreeMap::from([(format!("{PLANE}{PLANE_LANE_SEP}line-2"), rate())]);
    Arc::new(CostBasis::resolve_parts(Some(&prices), 0, &groups(limits)))
}

/// One micro per `widgets` and per `gadgets`.
fn rate() -> crate::config::RateEntryCfg {
    crate::config::RateEntryCfg {
        units: BTreeMap::from([
            (
                "widgets".into(),
                UnitRate::from_whole_micros(1).expect("a rate"),
            ),
            (
                "gadgets".into(),
                UnitRate::from_whole_micros(1).expect("a rate"),
            ),
        ]),
    }
}

fn groups(limits: &[String]) -> BTreeMap<String, GroupCfg> {
    // The limit grammar refuses an `of:` naming a unit no plane declares, so the fixture sum is
    // installed before the first limit is parsed (one process per test: nothing else installs it).
    install_fixture();
    BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: limits
                .iter()
                .map(|yaml| {
                    busbar_contract::yaml::from_str::<LimitCfg>(yaml).expect("the limit parses")
                })
                .collect(),
            ..Default::default()
        },
    )])
}

fn key(id: &str) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: Some("g".into()),
        revision: 1,
        ..Default::default()
    })
}

/// The audit rows a unit's post was handed: (action, resource, outcome, principal).
#[derive(Default)]
struct AuditedPost(std::sync::Mutex<Vec<(String, String, &'static str, String)>>);
impl EndPost for AuditedPost {
    fn post(&self, _: &UnitCtx, _: Ended) {}
    fn audit(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        self.0.lock().unwrap().push((
            action.to_string(),
            resource.to_string(),
            outcome,
            principal.to_string(),
        ));
    }
}

struct Rig {
    gov: Arc<GovState>,
    money: PlaneMoney,
    post: Arc<AuditedPost>,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
}

impl Rig {
    async fn new(id: &str, limits: &[String]) -> Self {
        Self::over(id, rates(limits)).await
    }

    /// A rig whose fixture plane's lane names no price ([`unpriced_rates`]).
    async fn unpriced(id: &str, limits: &[String]) -> Self {
        Self::over(id, unpriced_rates(limits)).await
    }

    async fn over(id: &str, cost: Arc<CostBasis>) -> Self {
        install_fixture();
        let gov = Arc::new(
            GovState::new_with_core(crate::real_store::core().await, None, None)
                .await
                .expect("gov"),
        );
        let post = Arc::new(AuditedPost::default());
        let money = PlaneMoney::new(gov.clone(), post.clone());
        Self {
            gov,
            money,
            post,
            cost,
            key: key(id),
        }
    }

    /// Open unit `unit` on the fixture plane's lane (or `plane`'s).
    fn open_on(&self, unit: u64, plane: &str) {
        self.money.open(
            UnitKey::new(unit),
            UnitMoney {
                key: self.key.clone(),
                cost: self.cost.clone(),
                member_set: Default::default(),
                lane: lane(plane).into(),
                classes: Arc::from(vec!["widgets".to_string(), "gadgets".to_string()]),
                arrived: NOW,
                fee: FeeRefund::CallerStatus,
                charge: Default::default(),
            },
        );
    }

    /// Settle `widgets` of usage on the fixture plane's lane: the count a budget has used before
    /// the session.
    fn settled(&self, widgets: u64) {
        self.gov.record_usage(
            &self.cost,
            &self.key,
            "",
            &lane(PLANE),
            &BTreeMap::from([("widgets".to_string(), widgets)]),
            NOW,
        );
    }
}

/// A checkpoint's cumulative report: `widgets` and `gadgets` so far.
fn reported(widgets: u64, gadgets: u64) -> [UnitCount; 2] {
    [
        UnitCount {
            class: WIDGETS,
            source: UNITS_REPORTED,
            amount: widgets,
        },
        UnitCount {
            class: GADGETS,
            source: UNITS_REPORTED,
            amount: gadgets,
        },
    ]
}

fn monthly_hard(cap: u64) -> Vec<String> {
    vec![format!("{{ budget: {cap}, of: {SUM}, per: month }}")]
}

fn monthly_finish(cap: u64) -> Vec<String> {
    vec![format!(
        "{{ budget: {cap}, of: {SUM}, per: month, on_exhaustion: finish }}"
    )]
}

#[tokio::test]
async fn a_held_unit_on_a_monthly_hard_unit_budget_is_cut_at_the_checkpoint_that_dries_it() {
    let r = Rig::new("vk_blive_cut_hard", &monthly_hard(100)).await;
    r.settled(40);
    r.open_on(1, PLANE);
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(30, 29)),
        Checkpoint::Continue,
        "59 of the 60 left: the session runs on"
    );
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(30, 30)),
        Checkpoint::Cut,
        "the checkpoint whose usage of the unit reaches the 60 left cuts the session"
    );
    assert!(
        r.post.0.lock().unwrap().is_empty(),
        "a hard cut records no overshoot"
    );
}

#[tokio::test]
async fn a_request_unit_on_a_dry_unit_budget_finishes() {
    let r = Rig::new("vk_blive_cut_request", &monthly_hard(100)).await;
    r.settled(100);
    r.open_on(1, PLANE);
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(1_000, 1_000)),
        Checkpoint::Continue,
        "a request unit in flight finishes (W2f)"
    );
}

#[tokio::test]
async fn two_sessions_on_one_key_both_stop_on_a_dry_unit_budget() {
    let r = Rig::new("vk_blive_cut_two", &monthly_hard(10)).await;
    r.settled(10);
    for unit in [1, 2] {
        r.open_on(unit, PLANE);
        assert_eq!(r.money.session_opened(&ctx(unit)), Ok(()));
    }
    for unit in [1, 2] {
        assert_eq!(
            r.money.checkpoint(&ctx(unit), &reported(1, 0)),
            Checkpoint::Cut,
            "session {unit} stops on the dry unit budget"
        );
    }
}

/// A session whose lane counts nothing toward the unit (the same class names on a plane that
/// declares no such sum) cannot overspend that unit's budget: a dry budget of the unit does not
/// cut it. Admission still refuses its NEXT unit of work (`bucket_blocked`).
#[tokio::test]
async fn a_session_that_uses_none_of_the_unit_is_not_cut_by_its_dry_budget() {
    let r = Rig::new("vk_blive_cut_other", &monthly_hard(10)).await;
    r.settled(10);
    r.open_on(1, OTHER_PLANE);
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(500, 500)),
        Checkpoint::Continue,
        "no usage of the unit: nothing of its budget is spent"
    );
}

/// Money and a unit on one chain: the session is cut by whichever hard remaining its usage
/// exhausts first. Here the unit dries while money has plenty left.
#[tokio::test]
async fn the_unit_budget_cuts_while_the_money_budget_has_room() {
    let mut limits = monthly_hard(100);
    limits.push("{ budget: 100000, per: month }".to_string());
    let r = Rig::new("vk_blive_cut_both", &limits).await;
    r.open_on(1, PLANE);
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(99, 0)),
        Checkpoint::Continue
    );
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(100, 0)),
        Checkpoint::Cut,
        "100 micros of a 1,000-cent money budget, but all 100 of the unit"
    );
}

#[tokio::test]
async fn a_session_on_a_dry_finish_unit_budget_runs_on_and_its_overshoot_is_recorded_once() {
    let r = Rig::new("vk_blive_cut_finish", &monthly_finish(100)).await;
    r.settled(40);
    r.open_on(2, PLANE);
    assert_eq!(r.money.session_opened(&ctx(2)), Ok(()));
    let verdicts = [(59, 0), (60, 20), (60, 50), (60, 50)]
        .map(|(widgets, gadgets)| r.money.checkpoint(&ctx(2), &reported(widgets, gadgets)));
    assert_eq!(
        verdicts,
        [Checkpoint::Continue; 4],
        "a dry finish budget of a unit never cuts the session"
    );
    let rows = r.post.0.lock().unwrap().clone();
    assert_eq!(
        rows,
        vec![(
            "budget_overshoot".to_string(),
            "unit:2 limit:group:g@month of:widget_points overshoot:20".to_string(),
            busbar_contract::vocab::OUTCOME_DEGRADED,
            "vk_blive_cut_finish".to_string(),
        )],
        "one audit row for the crossing (80 used of the 60 left), under the key"
    );
    let counted = {
        let all = r.money.shard(UnitKey::new(2));
        all.get(&UnitKey::new(2))
            .expect("the unit is open")
            .unit_overshoot
            .to_vec()
    };
    assert_eq!(
        counted,
        vec![(
            busbar_contract::kept::Text::fixed("group:g@month"),
            SUM,
            Count::from(50u64),
        )],
        "the largest overshoot so far (110 used of the 60 left) is kept against the limit"
    );
}

// LOCKED RULE 4: an unpriced unit costs nothing and can still be limited and budgeted by count. A
// lane with no price leaves a bucket's money spend underivable; that cuts a live session only
// where the bucket holds a money cap (fail closed), never where it holds none.

impl Rig {
    /// The fixture lane names no price, and the usage settled on it leaves every bucket's money
    /// spend underivable: the state the rule is about.
    fn assert_unpriceable(&self) {
        let one = BTreeMap::from([("widgets".to_string(), Count::from(1u64))]);
        assert_eq!(
            self.cost.price_counts_nanos(&lane(PLANE), &one),
            None,
            "the fixture plane's lane names no price"
        );
        let states = self.gov.budget_state(&self.cost, &self.key, NOW);
        assert!(!states.is_empty(), "the key's chain has buckets");
        assert!(
            states
                .iter()
                .all(|state| state.spend_micros_at_current_rate == i64::MAX),
            "the settled usage cannot be priced: {states:?}"
        );
    }
}

#[tokio::test]
async fn a_session_on_an_unpriced_lane_with_no_money_budget_is_not_cut_once_usage_settles() {
    let r = Rig::unpriced("vk_r4_unpriced_none", &[]).await;
    r.settled(40);
    r.assert_unpriceable();
    r.open_on(1, PLANE);
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    for (widgets, gadgets) in [(30, 30), (1_000, 1_000)] {
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(widgets, gadgets)),
            Checkpoint::Continue,
            "no money cap on the chain: an unpriced lane is never cut by money ({widgets}, {gadgets})"
        );
    }
    let states = r.gov.budget_state(&r.cost, &r.key, NOW);
    assert!(
        states.iter().all(|state| state.remaining_micros.is_none()),
        "a bucket with no money cap has no money remaining, priced or not: {states:?}"
    );
}

#[tokio::test]
async fn a_session_on_an_unpriced_lane_with_only_a_unit_budget_runs_until_the_unit_budget_dries() {
    let r = Rig::unpriced("vk_r4_unpriced_unit", &monthly_hard(100)).await;
    r.settled(40);
    r.assert_unpriceable();
    r.open_on(1, PLANE);
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(30, 29)),
        Checkpoint::Continue,
        "59 of the 60 left of the unit: the session runs on, whatever money cannot price"
    );
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(30, 30)),
        Checkpoint::Cut,
        "the checkpoint whose usage of the unit reaches the 60 left cuts the session"
    );
    assert!(
        r.post.0.lock().unwrap().is_empty(),
        "a hard cut records no overshoot"
    );
}

/// The other half of the rule's edge: where a bucket DOES hold a money cap, usage that cannot be
/// priced leaves it no money remaining and a live session on it is cut (fail closed).
#[tokio::test]
async fn a_session_on_an_unpriced_lane_under_a_money_budget_is_cut_fail_closed() {
    let r = Rig::unpriced(
        "vk_r4_unpriced_money",
        &["{ budget: 100000, per: month }".to_string()],
    )
    .await;
    r.settled(40);
    r.assert_unpriceable();
    r.open_on(1, PLANE);
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(1, 0)),
        Checkpoint::Cut,
        "a money cap whose spend cannot be priced has nothing left"
    );
    let states = r.gov.budget_state(&r.cost, &r.key, NOW);
    let capped = states
        .iter()
        .find(|state| state.bucket_id == "group:g@month")
        .expect("the group's monthly budget is on the chain");
    assert_eq!(capped.remaining_micros, Some(0), "{states:?}");
}
