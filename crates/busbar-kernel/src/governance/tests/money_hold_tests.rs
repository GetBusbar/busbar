// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A money budget is a HOLD at the price of the member core routed to. Request order: plane ->
//! verify -> approve -> choose member -> admit -> carry. Admission holds
//! the operator's per-thing estimate priced at the chosen member's lane; a fallback to another member
//! re-holds at that member's price (top up or release); a member not known at admission holds the
//! dearest of the walk's candidates. Exhaustion is the existing `on_exhaust` (refuse, or the named
//! `downgrade_to`) and `on_exhaustion: finish` (admission unchanged). Unpriced usage is refused for a
//! principal with a spend budget (`unpriced_class`), never priced as nothing.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::count::Count;

use crate::config::groups::{GroupCfg, LimitCfg};
use crate::config::RateEntryCfg;
use crate::cost::CostBasis;
use crate::governance::{budget_window, whole_count, GovState, HoldAt, LimitBlocked, VirtualKey};

/// Two members of one walk on the flat card: one widget costs one minor unit on `CHEAP`, three on
/// `DEAR`.
const CHEAP: &str = "hold-cheap";
const DEAR: &str = "hold-dear";
/// A member of a plane with no card of its own: billing is off for it.
const OFF: &str = "hold-off\u{1f}member";
/// A member the present flat card names no entry for.
const UNNAMED: &str = "hold-unnamed";
/// 2023-11-14 22:13:20 UTC: mid-month.
const NOW: u64 = 1_700_000_000;

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

fn limit(yaml: &str) -> LimitCfg {
    busbar_contract::yaml::from_str(yaml).expect("the limit parses")
}

/// Group `g` with `limits`, over the flat card pricing `CHEAP` and `DEAR`.
fn priced(limits: &[&str]) -> CostBasis {
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: limits.iter().map(|yaml| limit(yaml)).collect(),
            ..Default::default()
        },
    )]);
    let card: BTreeMap<String, RateEntryCfg> = BTreeMap::from([
        (
            CHEAP.to_string(),
            RateEntryCfg::of([("widgets", 10_000_000)]),
        ),
        (
            DEAR.to_string(),
            RateEntryCfg::of([("widgets", 30_000_000)]),
        ),
    ]);
    CostBasis::resolve_parts(Some(&card), 0, &groups)
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: id.to_string(),
        generation_hash: format!("h:{id}"),
        name: id.to_string(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some("g".to_string()),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

/// The operator's estimate: `n` widgets.
fn widgets(n: u64) -> Vec<(&'static str, Count)> {
    vec![("widgets", whole_count(n))]
}

/// The money held on group `g`'s monthly budget, in minor units.
fn held(g: &GovState) -> i64 {
    g.money_reserved_minor(
        &crate::cost::group_bucket_id("g", "month", None),
        budget_window("month", NOW),
    )
}

fn admit(
    g: &GovState,
    cm: &CostBasis,
    k: &VirtualKey,
    member_set: &str,
    estimate: u64,
    hold: HoldAt<'_>,
) -> Result<crate::governance::AdmitGrant, Box<LimitBlocked>> {
    g.try_admit_held(cm, k, member_set, NOW, None, &widgets(estimate), hold)
        .map_err(Box::new)
}

fn metric_of(blocked: &LimitBlocked) -> (&'static str, Option<&str>) {
    match blocked {
        LimitBlocked::Limit {
            metric,
            downgrade_to,
            ..
        } => (metric, downgrade_to.as_deref()),
        other => panic!("expected a limit refusal, got {other:?}"),
    }
}

/// Admission holds the estimate at the ROUTED member's price, not the walk's dearest: 5 widgets on
/// `DEAR` hold 15, on `CHEAP` 5. Each hold is given back when its admission ends.
#[tokio::test]
async fn admission_holds_the_estimate_at_the_routed_members_price() {
    let g = gov().await;
    let cm = priced(&["{ budget: 100, per: month }"]);
    let k = key("vk_hold_routed");
    let dear = admit(&g, &cm, &k, "", 5, HoldAt::Member(DEAR)).expect("15 of 100");
    assert_eq!(held(&g), 15, "5 widgets at the dear member's price");
    let cheap = admit(&g, &cm, &k, "", 5, HoldAt::Member(CHEAP)).expect("20 of 100");
    assert_eq!(held(&g), 20, "and 5 at the cheap member's");
    drop(dear);
    assert_eq!(held(&g), 5, "an admission's end gives its hold back");
    drop(cheap);
    assert_eq!(held(&g), 0);
}

/// A hold that does not fit is the budget's own refusal (default `on_exhaust`: refuse), holds
/// nothing, and leaves room for a member whose hold fits.
#[tokio::test]
async fn a_hold_that_does_not_fit_is_the_budgets_refusal_and_holds_nothing() {
    let g = gov().await;
    let cm = priced(&["{ budget: 20, per: month }"]);
    let k = key("vk_hold_refused");
    let first = admit(&g, &cm, &k, "", 5, HoldAt::Member(DEAR)).expect("15 of 20");
    let refused = admit(&g, &cm, &k, "", 5, HoldAt::Member(DEAR)).unwrap_err();
    assert_eq!(metric_of(&refused), ("budget", None), "{refused:?}");
    assert_eq!(held(&g), 15, "the refusal holds nothing");
    let second = admit(&g, &cm, &k, "", 5, HoldAt::Member(CHEAP)).expect("15 + 5 fits 20");
    assert_eq!(held(&g), 20);
    drop((first, second));
    assert_eq!(held(&g), 0);
}

/// A member not known at admission (an auto lane: the upstream picks after the call) holds the
/// dearest price among the walk's candidates.
#[tokio::test]
async fn a_member_not_known_at_admission_holds_the_dearest_candidates_price() {
    let g = gov().await;
    let cm = priced(&["{ budget: 100, per: month }"]);
    let k = key("vk_hold_dearest");
    let candidates: [Arc<str>; 2] = [Arc::from(CHEAP), Arc::from(DEAR)];
    let grant = admit(&g, &cm, &k, "", 5, HoldAt::Dearest(&candidates)).expect("15 of 100");
    assert_eq!(held(&g), 15, "the dearest candidate's price");
    drop(grant);
    assert_eq!(held(&g), 0);
}

/// On fallback to another member the hold follows it: up to the dearer member's price, back down to
/// the cheaper one's. A re-hold that does not fit is refused as the budget, and the hold stands.
#[tokio::test]
async fn a_fallback_reholds_at_the_new_members_price() {
    let g = gov().await;
    let cm = priced(&["{ budget: 20, per: month }"]);
    let k = key("vk_hold_fallback");
    let grant = admit(&g, &cm, &k, "", 5, HoldAt::Member(CHEAP)).expect("5 of 20");
    assert_eq!(held(&g), 5);
    g.rehold(&cm, &k, &grant, "", NOW, &widgets(5), HoldAt::Member(DEAR))
        .expect("15 of 20");
    assert_eq!(held(&g), 15, "topped up to the dear member's price");
    g.rehold(&cm, &k, &grant, "", NOW, &widgets(5), HoldAt::Member(CHEAP))
        .expect("back to 5");
    assert_eq!(held(&g), 5, "released down to the cheap member's price");

    let other = admit(&g, &cm, &k, "", 5, HoldAt::Member(DEAR)).expect("5 + 15 fits 20");
    assert_eq!(held(&g), 20);
    let refused = g
        .rehold(&cm, &k, &grant, "", NOW, &widgets(5), HoldAt::Member(DEAR))
        .unwrap_err();
    assert_eq!(metric_of(&refused), ("budget", None), "{refused:?}");
    assert_eq!(held(&g), 20, "a refused re-hold leaves the hold as it was");
    drop((grant, other));
    assert_eq!(held(&g), 0);
}

/// Exhaustion is the EXISTING `on_exhaust`: a hold that does not fit a budget declaring
/// `on_exhaust: downgrade` is refused naming its `downgrade_to`, as a dry budget is.
#[tokio::test]
async fn a_hold_that_does_not_fit_names_the_budgets_downgrade() {
    crate::tests::bind_llm_plane();
    let g = gov().await;
    let cm =
        priced(&["{ budget: 10, per: month, pool: a, on_exhaust: downgrade, downgrade_to: b }"]);
    let k = key("vk_hold_downgrade");
    let refused = admit(&g, &cm, &k, "a", 5, HoldAt::Member(DEAR)).unwrap_err();
    assert_eq!(metric_of(&refused), ("budget", Some("b")), "{refused:?}");
    admit(&g, &cm, &k, "a", 5, HoldAt::Member(CHEAP)).expect("5 of 10 fits");
}

/// The up-front downgrade read counts the money other admissions hold: a budget held whole by an
/// admission in flight re-routes the next request through `downgrade_to` before its walk.
#[tokio::test]
async fn a_budget_held_whole_downgrades_the_next_request() {
    crate::tests::bind_llm_plane();
    let g = gov().await;
    let cm =
        priced(&["{ budget: 15, per: month, pool: a, on_exhaust: downgrade, downgrade_to: b }"]);
    let k = key("vk_hold_downgrade_read");
    let read = |g: &GovState| {
        g.budget_downgrade(
            &cm,
            &k,
            "",
            "a",
            busbar_kernel_ledger::cost::FeeUnits::EVERY,
            NOW,
        )
    };
    assert_eq!(read(&g), None, "nothing held: not dry");
    let grant = admit(&g, &cm, &k, "a", 5, HoldAt::Member(DEAR)).expect("15 of 15");
    assert_eq!(
        read(&g).as_deref(),
        Some("b"),
        "held whole: the next request re-routes"
    );
    drop(grant);
    assert_eq!(read(&g), None, "given back: not dry again");
}

/// `on_exhaustion: finish` changes no admission: a hold that does not fit is refused either way.
#[tokio::test]
async fn a_finish_budget_still_refuses_a_hold_that_does_not_fit() {
    let g = gov().await;
    let cm = priced(&["{ budget: 10, per: month, on_exhaustion: finish }"]);
    let k = key("vk_hold_finish");
    let refused = admit(&g, &cm, &k, "", 5, HoldAt::Member(DEAR)).unwrap_err();
    assert_eq!(metric_of(&refused), ("budget", None), "{refused:?}");
    assert_eq!(held(&g), 0);
}

/// Unpriced usage is refused for a principal with a spend budget, named `unpriced_class`: a member
/// whose plane has no card (billing off) and one the present card names no entry for. A principal
/// with no spend budget is admitted (unpriced usage is recorded, not billed).
#[tokio::test]
async fn a_spend_budget_principal_is_refused_an_unpriced_member() {
    let g = gov().await;
    let cm = priced(&["{ budget: 100, per: month }"]);
    let k = key("vk_hold_unpriced");
    for member in [OFF, UNNAMED] {
        let refused = admit(&g, &cm, &k, "", 5, HoldAt::Member(member)).unwrap_err();
        assert_eq!(
            metric_of(&refused),
            ("unpriced_class", None),
            "{member}: {refused:?}"
        );
        let (status, _, message, retry_after) = crate::ingress::limit_refusal("", &refused);
        assert_eq!(status.as_u16(), 409, "{message}");
        assert!(message.contains("unpriced"), "{message}");
        assert_eq!(retry_after, None);
    }
    let candidates: [Arc<str>; 2] = [Arc::from(CHEAP), Arc::from(OFF)];
    let refused = admit(&g, &cm, &k, "", 5, HoldAt::Dearest(&candidates)).unwrap_err();
    assert_eq!(
        metric_of(&refused),
        ("unpriced_class", None),
        "a candidate that cannot be priced has no dearest price: {refused:?}"
    );
    assert_eq!(held(&g), 0);

    let counted = priced(&["{ requests: 100, per: month }"]);
    admit(&g, &counted, &k, "", 5, HoldAt::Member(OFF))
        .expect("no spend budget: recorded, not billed, never refused");
}

/// The hold is given back when the unit's counts post: the actual is billed once, the estimate is
/// never left held beside it.
#[tokio::test]
async fn the_hold_is_given_back_when_the_counts_post() {
    let g = gov().await;
    let cm = priced(&["{ budget: 100, per: month }"]);
    let k = key("vk_hold_settled");
    let grant = admit(&g, &cm, &k, "", 5, HoldAt::Member(DEAR)).expect("15 of 100");
    assert_eq!(held(&g), 15);
    let actual = BTreeMap::from([("widgets".to_string(), whole_count(4))]);
    g.record_counts_settled(&cm, &k, &grant, "", DEAR, None, &actual, NOW)
        .expect("the actual counts post");
    assert_eq!(held(&g), 0, "the hold is given back once the counts are in");
    let refused = admit(&g, &cm, &k, "", 30, HoldAt::Member(DEAR)).unwrap_err();
    assert_eq!(
        metric_of(&refused),
        ("budget", None),
        "12 billed + 90 held passes 100: {refused:?}"
    );
    admit(&g, &cm, &k, "", 29, HoldAt::Member(DEAR)).expect("12 billed + 87 held fits 100");
}
