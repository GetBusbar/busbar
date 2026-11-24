// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2b: THE LIVE CUT IS UNCHANGED WHEN A HELD SESSION PUBLISHES EACH RUNNING REPORT. With the
//! dark seam building and held sessions publishing, every accepted running report moves the cells
//! at once (so other units' limits see it); the session's own cut judges its usage against the
//! remaining BEFORE its own published part, so it fires at the same report as today. The fixtures
//! are the held-session cut tests' (`unit_budget_cut_tests.rs`, `money_tests.rs`), each script run
//! once as today and once publishing.

use std::collections::BTreeMap;

use busbar_contract::caps::OriginKind;
use busbar_contract::measurement::UNITS_REPORTED;
use busbar_contract::records::VirtualKey;
use busbar_kernel_ledger::cost::{UnitRate, PLANE_LANE_SEP};

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::governance::batch::seam;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::registry::Generation;

/// The unit-cut fixture's plane and sum (as `unit_budget_cut_tests.rs` installs them).
const PLANE: &str = "blive-unit-cut-own";
const SUM: &str = "widget_points";
const WIDGETS: u32 = 0;
const GADGETS: u32 = 1;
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

fn lane() -> String {
    format!("{PLANE}{PLANE_LANE_SEP}line-1")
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

/// Group `g` with `limits` (the config grammar) over a card pricing the fixture lane.
fn unit_rates(limits: &[String]) -> Arc<CostBasis> {
    install_fixture();
    let groups = BTreeMap::from([(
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
    )]);
    let prices = BTreeMap::from([(lane(), rate())]);
    Arc::new(CostBasis::resolve_parts(Some(&prices), 0, &groups))
}

/// Group `g` with one monthly money budget of `cents` over a card of one micro per widget.
fn money_rates(cents: u64) -> Arc<CostBasis> {
    install_fixture();
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                selected: None,
                of: None,
                metric: LimitMetric::Budget,
                amount: cents,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    let prices = BTreeMap::from([(lane(), rate())]);
    Arc::new(CostBasis::resolve_parts(Some(&prices), 0, &groups))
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

/// The audit rows a unit's post was handed: (action, resource).
#[derive(Default)]
struct AuditedPost(std::sync::Mutex<Vec<(String, String)>>);
impl EndPost for AuditedPost {
    fn post(&self, _: &UnitCtx, _: Ended) {}
    fn audit(&self, action: &str, resource: &str, _: &'static str, _: &str) {
        self.0
            .lock()
            .unwrap()
            .push((action.to_string(), resource.to_string()));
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
    async fn new(id: &str, cost: Arc<CostBasis>) -> Self {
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

    fn open(&self, unit: u64) {
        self.money.open(
            UnitKey::new(unit),
            UnitMoney {
                key: self.key.clone(),
                cost: self.cost.clone(),
                member_set: String::new(),
                lane: lane().into(),
                classes: Arc::from(vec!["widgets".to_string(), "gadgets".to_string()]),
                arrived: NOW,
                fee: FeeRefund::CallerStatus,
                charge: Default::default(),
            },
        );
    }

    /// Open `unit` and hold it as `held` says.
    fn hold(&self, unit: u64, live: bool) {
        self.open(unit);
        if live {
            self.money.session_live(&ctx(unit));
        } else {
            assert_eq!(self.money.session_opened(&ctx(unit)), Ok(()));
        }
    }

    /// Settle `widgets` before the session: what the budget has used already.
    fn settled(&self, widgets: u64) {
        self.gov.record_usage(
            &self.cost,
            &self.key,
            "",
            &lane(),
            &BTreeMap::from([("widgets".to_string(), widgets)]),
            NOW,
        );
    }

    /// The count of the fixture sum the key's chain has used, as its budget state reads it.
    fn used(&self) -> Count {
        self.gov
            .budget_state(&self.cost, &self.key, NOW)
            .iter()
            .find(|state| state.unit.as_deref() == Some(SUM))
            .and_then(|state| state.used)
            .expect("the unit budget's state")
    }
}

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

/// The verdicts of `script` on a fresh rig, as today (`publish` false) or publishing.
async fn verdicts(
    id: &str,
    cost: Arc<CostBasis>,
    settled: u64,
    live: bool,
    script: &[(u64, u64)],
    publish: bool,
) -> (Vec<Checkpoint>, Rig) {
    let r = Rig::new(id, cost).await;
    if settled != 0 {
        r.settled(settled);
    }
    r.hold(1, live);
    let capture = publish.then(seam::capture);
    if let Some(capture) = &capture {
        seam::publish_sessions(capture);
    }
    let out = script
        .iter()
        .map(|(widgets, gadgets)| r.money.checkpoint(&ctx(1), &reported(*widgets, *gadgets)))
        .collect();
    drop(capture);
    (out, r)
}

fn monthly_hard(cap: u64) -> Vec<String> {
    vec![format!("{{ budget: {cap}, of: {SUM}, per: month }}")]
}

#[tokio::test]
async fn a_held_session_on_a_hard_unit_budget_is_cut_at_the_same_report_as_today() {
    let script = [(10, 10), (20, 20), (30, 29), (30, 30)];
    for live in [false, true] {
        let (today, today_rig) = verdicts(
            "vk_b2b_cut_unit",
            unit_rates(&monthly_hard(100)),
            40,
            live,
            &script,
            false,
        )
        .await;
        assert_eq!(
            today,
            [
                Checkpoint::Continue,
                Checkpoint::Continue,
                Checkpoint::Continue,
                Checkpoint::Cut
            ],
            "today (live {live}): cut at the report reaching the 60 left"
        );
        assert_eq!(
            today_rig.used(),
            Count::from(40u64),
            "today a running report moves no cell"
        );
        let (publishing, r) = verdicts(
            "vk_b2b_cut_unit",
            unit_rates(&monthly_hard(100)),
            40,
            live,
            &script,
            true,
        )
        .await;
        assert_eq!(
            publishing, today,
            "live {live}: the cut fires at the same report"
        );
        assert_eq!(
            r.used(),
            Count::from(100u64),
            "live {live}: every accepted report is in the cells (40 settled + 60)"
        );
    }
}

#[tokio::test]
async fn a_held_session_on_a_hard_money_budget_is_cut_at_the_same_report_as_today() {
    // One cent: 10,000 micros at one micro per widget.
    let script = [(2_000, 0), (5_000, 0), (9_999, 0), (10_000, 0)];
    for live in [false, true] {
        let (today, _) =
            verdicts("vk_b2b_cut_money", money_rates(1), 0, live, &script, false).await;
        assert_eq!(
            today,
            [
                Checkpoint::Continue,
                Checkpoint::Continue,
                Checkpoint::Continue,
                Checkpoint::Cut
            ],
            "today (live {live})"
        );
        let (publishing, _) =
            verdicts("vk_b2b_cut_money", money_rates(1), 0, live, &script, true).await;
        assert_eq!(
            publishing, today,
            "live {live}: the cut fires at the same report"
        );
    }
}

/// A finish budget of a unit: the crossing is audited at the same report, with the same overshoot.
#[tokio::test]
async fn a_finish_unit_budget_s_crossing_is_audited_as_today() {
    let finish = vec![format!(
        "{{ budget: 100, of: {SUM}, per: month, on_exhaustion: finish }}"
    )];
    let script = [(59, 0), (60, 20)];
    let (today, today_rig) = verdicts(
        "vk_b2b_finish",
        unit_rates(&finish),
        40,
        false,
        &script,
        false,
    )
    .await;
    let (publishing, r) = verdicts(
        "vk_b2b_finish",
        unit_rates(&finish),
        40,
        false,
        &script,
        true,
    )
    .await;
    assert_eq!(publishing, today);
    assert_eq!(
        *r.post.0.lock().unwrap(),
        *today_rig.post.0.lock().unwrap(),
        "the one crossing row, overshoot 20, as today"
    );
}

/// What the ruling adds: a second session on the key sees the first's published running usage
/// (today it sees only settled usage), so the shared budget's cut can only come sooner.
#[tokio::test]
async fn a_second_session_sees_the_first_session_s_published_running_usage() {
    for publish in [false, true] {
        let r = Rig::new("vk_b2b_two", unit_rates(&monthly_hard(100))).await;
        r.settled(40);
        r.hold(1, true);
        r.hold(2, true);
        let capture = publish.then(seam::capture);
        if let Some(capture) = &capture {
            seam::publish_sessions(capture);
        }
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(50, 0)),
            Checkpoint::Continue,
            "50 of the 60 left"
        );
        let second = r.money.checkpoint(&ctx(2), &reported(30, 0));
        if publish {
            assert_eq!(
                second,
                Checkpoint::Cut,
                "10 left once the first published 50"
            );
        } else {
            assert_eq!(second, Checkpoint::Continue, "today: 30 of the 60 left");
        }
    }
}
