// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R10-LEASE, designer 1A's ruling FLEET-FIRST-LEASE: THE FIRST LEASE IS WARM, AND IT IS THE
//! NODE'S SHARE.
//!
//! (i) Config apply and every tick open and claim a lease for every capped bucket, off the request
//! path; a request never claims, and a lease no claim reached yet refuses (fails closed).
//! (ii) The first ask is the per-node share, `max(one admission, ceil(room / N))` with N the
//! roster's live nodes, never the whole room; renewal stays "one more plus as much again as used",
//! capped by the room; a lease idle over its last R ticks (R = `refresh_ticks`) gives back what it
//! holds unspent above one admission, on the tick, through the one floored return.
//!
//! RED before the fix: no lease is warm before a request opens one, so a burst on a cold bucket is
//! refused whole (CI 40767, `e2e_money_promised`: 0 of K = 3), and nothing ever flows back from an
//! idle node before its restart.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::VirtualKey;
use crate::persistence::facade::CoreStore;

const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet-lease-share";

fn rates(metric: LimitMetric, amount: u64, fee: i64) -> CostBasis {
    let groups = BTreeMap::from([(
        String::from(GROUP),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric,
                amount,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, fee, &groups)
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

fn bucket() -> String {
    crate::cost::group_bucket_id(GROUP, "day", None)
}

/// One admission on the cold path: the request opens its lease in memory (no store call) and
/// admission spends only credit the node holds.
fn admit_held(node: &GovState, cm: &CostBasis, key: &VirtualKey) -> bool {
    node.open_fleet_leases(cm, key, NOW);
    node.try_admit(cm, key, "", NOW).is_ok()
}

/// Admissions until the first refusal, bounded by `most`.
fn admit_until_refused(node: &GovState, cm: &CostBasis, key: &VirtualKey, most: u64) -> u64 {
    let mut admitted = 0;
    while admitted < most && admit_held(node, cm, key) {
        admitted += 1;
    }
    admitted
}

/// The housekeeping tick's renewal on `node`.
async fn tick(node: &GovState, cm: &CostBasis) {
    let _ = node.renew_fleet_grants(cm, NOW).await;
}

/// The requests credit this node's lease on the bucket holds (0: no lease).
fn held(node: &GovState) -> u64 {
    node.fleet
        .leases()
        .get(&bucket())
        .map_or(0, |lease| lease.granted.requests)
}

/// 1A's red. Two live nodes share a room of 4 requests; node A takes no request at all. Each
/// node's apply-and-tick warms its lease with its per-node share (A, first, ceil(4 / 2) = 2: never
/// the whole room). B admits its share, then, once A has been idle over R ticks and gave back what
/// it holds above one admission, B admits the rest: every request of the room but the one A keeps.
/// At no point does A hold more than its share plus one.
#[tokio::test]
async fn an_idle_node_takes_its_share_and_gives_it_back_so_the_busy_node_admits_the_rest() {
    const ROOM: u64 = 4;
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let cm = rates(LimitMetric::Requests, ROOM, 0);
    let kb = key("vk_fleet_share_b");

    // Config apply, then its warming tick: A's first, then B's.
    a.apply_fleet_cap_lists(&cm);
    b.apply_fleet_cap_lists(&cm);
    tick(&a, &cm).await;
    tick(&b, &cm).await;
    let share = held(&a);
    assert_eq!(
        share, 2,
        "A's first lease is warm and holds its per-node share ceil(room / N), never the whole room"
    );

    let mut admitted = admit_until_refused(&b, &cm, &kb, ROOM);
    assert!(
        admitted >= 1,
        "B's warm lease admits its share with no tick between the apply and the burst"
    );
    let rounds = crate::governance::batch::ColdReadPolicy::default().refresh_ticks * 2 + 4;
    for _ in 0..rounds {
        tick(&a, &cm).await;
        tick(&b, &cm).await;
        assert!(
            held(&a) <= share + 1,
            "an idle node never holds more than its share plus one admission"
        );
        admitted += admit_until_refused(&b, &cm, &kb, ROOM);
    }
    assert_eq!(
        admitted,
        ROOM - 1,
        "after A's idle return B admits the rest of the room: all of it but A's one admission"
    );
    assert_eq!(held(&a), 1, "the idle node keeps one admission's credit");
}

/// One node (N = 1), a budget of exactly K fees, a burst of 2K right after the apply and its
/// warming tick, with no tick inside the burst: exactly K are admitted, never fewer (the cold
/// lease's first ask is the whole room on a fleet of one) and never more. The kernel half of
/// `e2e_money_promised` (CI 40767: 0 of K = 3).
#[tokio::test]
async fn a_cold_bucket_burst_on_one_node_after_apply_admits_exactly_k() {
    const FEE: i64 = 5;
    const K: u64 = 3;
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(LimitMetric::Budget, K * FEE.unsigned_abs(), FEE);
    let k = key("vk_fleet_share_burst");

    a.apply_fleet_cap_lists(&cm);
    tick(&a, &cm).await;
    assert_eq!(
        admit_until_refused(&a, &cm, &k, 2 * K),
        K,
        "a burst on a bucket warmed by the apply admits exactly K"
    );
}

/// A request on a lease no claim has reached yet is refused (fails closed): the request opens the
/// lease in memory and never claims. The warming tick's claim then lets the next one through.
#[tokio::test]
async fn a_request_on_a_cold_lease_is_refused_until_the_first_claim_lands() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(LimitMetric::Requests, 4, 0);
    let k = key("vk_fleet_share_cold");

    a.apply_fleet_cap_lists(&cm);
    assert!(
        !admit_held(&a, &cm, &k),
        "before the first claim lands a cold lease refuses"
    );
    assert_eq!(held(&a), 0, "the refused request claimed nothing");
    tick(&a, &cm).await;
    assert!(
        admit_held(&a, &cm, &k),
        "once the tick's claim landed the lease admits"
    );
}

/// R10-LEASE2, 1A's BLOCKER 2 (ruling (ii) for a lease that ever admitted): two live nodes share
/// a room of 6; node A admits 2 and then idles. Its idle return (after R ticks) gives back what it
/// holds above one more admission, and the SAME tick must not claim it again: a lease that admitted
/// nothing since the last tick asks only for what its next admission needs, never "as much again as
/// used". So B admits the rest of the room but A's one, and A ends holding exactly its use plus one.
/// RED before the fix: A's renewal, planned after its return in the same tick, re-claims the room it
/// just gave back (it holds 4 again) and B never admits its third request.
#[tokio::test]
async fn an_idle_return_is_not_reclaimed_by_the_same_tick_for_a_lease_that_admitted() {
    const ROOM: u64 = 6;
    const A_USED: u64 = 2;
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let cm = rates(LimitMetric::Requests, ROOM, 0);
    let (ka, kb) = (key("vk_fleet_share2_a"), key("vk_fleet_share2_b"));

    tick(&a, &cm).await;
    tick(&b, &cm).await;
    let share = held(&a);
    assert_eq!(share, 3, "A's first lease holds its share ceil(6 / 2)");
    assert_eq!(
        admit_until_refused(&a, &cm, &ka, A_USED),
        A_USED,
        "A admits on its share"
    );
    let mut admitted = admit_until_refused(&b, &cm, &kb, ROOM);
    let rounds = crate::governance::batch::ColdReadPolicy::default().refresh_ticks * 2 + 4;
    for _ in 0..rounds {
        tick(&a, &cm).await;
        tick(&b, &cm).await;
        assert!(
            held(&a) <= share + 1,
            "A never holds more than its share plus one admission"
        );
        admitted += admit_until_refused(&b, &cm, &kb, ROOM);
    }
    assert_eq!(
        held(&a),
        A_USED + 1,
        "after its idle return A holds its use plus one admission, and the tick did not re-claim"
    );
    assert_eq!(
        admitted,
        ROOM - A_USED - 1,
        "B admits the rest of the room but A's one"
    );
}

/// FLAKE-MCP-STDIO (CI 40811, `mcp_stdio_serve` `a_budgeted_stdio_session...`: the FIRST call of a
/// budget of 2 requests refused "Rate limit exceeded (group 'tiny': requests per hour)"). The stdio
/// line admission tops its lease up on the request path (`prepare_fleet_admission`, root
/// `serve_lines` `admit_line_on`) while the boot's renewal (`run_budget_flusher`) claims the same
/// lease off it. The renewal's first ask on one node is the whole room; if the line's top-up reads
/// the lease after that grant is COMMITTED but before it is ADOPTED, it finds the lease empty,
/// claims, is answered "exhausted" (the room is all this node's own, held by the renewal), and the
/// line is refused while this node holds the whole room. A top-up must never see a grant of its
/// own node in flight: it waits for the renewal under the one claim lock, then admits on the grant.
/// Here the line arrives exactly in that gap; the cap still holds (2 admitted, the third refused).
#[tokio::test]
async fn a_line_top_up_racing_the_boot_renewal_admits_on_the_renewal_s_grant() {
    const ROOM: u64 = 2;
    let store = crate::real_store::core().await;
    let a = Arc::new(node(&store).await);
    a.fleet.roster_for_test(1);
    let cm = Arc::new(rates(LimitMetric::Requests, ROOM, 0));
    let k = Arc::new(key("vk_fleet_share_line"));
    a.apply_fleet_cap_lists(&cm);

    // The line arrives between the renewal's commit and its adoption. With the claim lock free
    // there it tops up and is judged at once; held there, it waits for the renewal to finish.
    let in_gap: Arc<std::sync::Mutex<Option<bool>>> = Arc::default();
    {
        let (a2, cm2, k2, in_gap2) = (a.clone(), cm.clone(), k.clone(), in_gap.clone());
        a.fleet.on_renewal_committed(move || {
            Box::pin(async move {
                let free = a2.fleet.claiming.try_lock().is_ok();
                if free {
                    a2.prepare_fleet_caps(&cm2, &k2, "", NOW).await;
                    let admitted = a2.try_admit(&cm2, &k2, "", NOW).is_ok();
                    *in_gap2.lock().unwrap() = Some(admitted);
                }
            })
        });
    }
    tick(&a, &cm).await;
    assert_eq!(
        held(&a),
        ROOM,
        "the boot renewal's first ask on a fleet of one holds the whole room"
    );
    let seen = *in_gap.lock().unwrap();
    let first = match seen {
        Some(admitted) => admitted,
        None => {
            a.prepare_fleet_caps(&cm, &k, "", NOW).await;
            a.try_admit(&cm, &k, "", NOW).is_ok()
        }
    };
    assert!(
        first,
        "the first line of a budget of {ROOM} is admitted: this node holds the whole room, a \
         top-up racing the renewal's grant must not be refused as exhausted"
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    assert!(
        a.try_admit(&cm, &k, "", NOW).is_ok(),
        "the second line is within the room"
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    assert!(
        a.try_admit(&cm, &k, "", NOW).is_err(),
        "the third line is over the room: the cap still holds"
    );
}
