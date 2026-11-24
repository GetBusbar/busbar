// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::HashMap;

use super::{ConfigTables, EngineTablesView};
use crate::plane_driver::route_input::{
    LaneInput, MemberSetInput, OnExhaustedInput, SetMemberInput,
};

fn lane(model: &str, provider: &str) -> LaneInput {
    LaneInput {
        member: model.to_string(),
        provider: provider.to_string(),
        base_url: format!("https://{provider}.invalid"),
        max_concurrent: 1,
    }
}

fn member(lane_idx: usize, weight: u32) -> SetMemberInput {
    SetMemberInput { lane_idx, weight }
}

fn pool(
    name: &str,
    members: Vec<SetMemberInput>,
    on_exhausted: OnExhaustedInput,
) -> MemberSetInput {
    MemberSetInput {
        name: name.to_string(),
        members,
        on_exhausted,
    }
}

#[test]
fn the_tables_project_the_resolved_sections_in_lane_order() {
    let lanes = vec![lane("m-a", "pa"), lane("m-b", "pb")];
    let pools = vec![
        pool(
            "primary",
            vec![member(0, 3), member(1, 1)],
            OnExhaustedInput::FallbackMemberSet("spare".to_string()),
        ),
        pool("spare", vec![member(1, 1)], OnExhaustedInput::default()),
    ];
    let by_model: HashMap<String, usize> = [("m-a".to_string(), 0), ("m-b".to_string(), 1)].into();
    let t = ConfigTables::of(
        &lanes,
        &pools,
        &by_model,
        busbar_contract::config::UpstreamCreds::Passthrough,
    );
    assert_eq!(t.lane_count(), 2);
    let b = t.lane_view(1).expect("lane 1");
    assert_eq!(
        (b.member, b.route, b.base_url),
        ("m-b", "pb", "https://pb.invalid")
    );
    assert!(t.lane_view(2).is_none());
    assert_eq!(t.member_index("m-a"), Some(0));
    assert!(t.member_set_exists("primary") && !t.member_set_exists("m-a"));
    assert_eq!(t.member_set_members("primary"), vec![(0, 3), (1, 1)]);
    assert_eq!(t.on_exhausted_fallback("primary").as_deref(), Some("spare"));
    assert_eq!(t.on_exhausted_fallback("spare"), None);
    assert_eq!(
        t.upstream_creds(),
        busbar_contract::config::UpstreamCreds::Passthrough
    );
    let mut pools_seen: Vec<(&str, Vec<usize>)> = t.member_sets();
    pools_seen.sort();
    assert_eq!(
        pools_seen,
        vec![("primary", vec![0, 1]), ("spare", vec![1])]
    );
}

#[test]
fn the_queue_depth_is_the_one_the_walk_reports() {
    let t = ConfigTables::default();
    assert_eq!(t.queued_depth("config-tables-q"), 0);
    super::set_member_set_queued_depth("config-tables-q", 2);
    assert_eq!(t.queued_depth("config-tables-q"), 2);
    super::set_member_set_queued_depth("config-tables-q", 0);
    assert_eq!(t.queued_depth("config-tables-q"), 0);
}

/// Moved from busbar-kernel-egress `queue_depth_tests.rs`: the pool's own `QueueDepth` folded into
/// the node's one depth per pool, which the walk's counters change as waiters park and leave.
#[test]
fn a_pools_depth_follows_its_waiters_and_never_reads_below_empty() {
    let pool = "config-tables-follows-its-waiters";
    assert_eq!(super::change_member_set_queued_depth(pool, 1), 1);
    assert_eq!(super::change_member_set_queued_depth(pool, 1), 2);
    assert_eq!(super::change_member_set_queued_depth(pool, -1), 1);
    assert_eq!(
        super::change_member_set_queued_depth(pool, -5),
        0,
        "a depth never reads below empty"
    );
    assert_eq!(super::change_member_set_queued_depth(pool, 1), 1);
    assert_eq!(super::change_member_set_queued_depth(pool, -1), 0);
}

/// Two pools keep separate depths: a waiter of one is never counted in the other.
#[test]
fn each_pool_keeps_its_own_depth() {
    let (p, q) = ("config-tables-own-depth-p", "config-tables-own-depth-q");
    let t = ConfigTables::default();
    assert_eq!(super::change_member_set_queued_depth(p, 1), 1);
    assert_eq!(super::change_member_set_queued_depth(q, 1), 1);
    assert_eq!(super::change_member_set_queued_depth(p, 1), 2);
    assert_eq!(
        t.queued_depth(q),
        1,
        "the other pool's waiters are not this one's"
    );
    assert_eq!(super::change_member_set_queued_depth(p, -2), 0);
    assert_eq!(super::change_member_set_queued_depth(q, -1), 0);
}

#[test]
fn an_older_publication_restores_the_newer_queue_depth() {
    let set = "publication-order-fixture";
    let gauge = std::cell::Cell::new(0);
    let mut interleave = true;
    super::publish_queued_depth(set, 1, |old| {
        if std::mem::take(&mut interleave) {
            super::publish_queued_depth(set, 1, |new| gauge.set(new));
        }
        gauge.set(old);
    });
    assert_eq!(gauge.get(), 2);
    assert_eq!(super::queued_depth_of(set), 2);
    super::change_member_set_queued_depth(set, -2);
}
