// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the pick costs per member.

use crate::ports::DestinationId;
use crate::select::WeightedFloor;

fn offered(n: u64) -> Vec<(DestinationId, u32)> {
    (0..n).map(|i| (DestinationId::new(i), 1u32)).collect()
}

/// And the rotation itself is unchanged: the pick ORDER is the previous release's behaviour and is
#[test]
fn the_rotation_order_is_byte_identical_across_the_restructure() {
    let floor = WeightedFloor::new();
    let members = vec![
        (DestinationId::new(0), 5u32),
        (DestinationId::new(1), 3u32),
        (DestinationId::new(2), 1u32),
    ];
    let picked: Vec<DestinationId> = (0..18).filter_map(|_| floor.take_turn(&members)).collect();
    let expected: Vec<DestinationId> = [0, 1, 0, 2, 0, 1, 0, 1, 0, 0, 1, 0, 2, 0, 1, 0, 1, 0]
        .into_iter()
        .map(DestinationId::new)
        .collect();
    assert_eq!(picked, expected, "the smooth weighted rotation over 5/3/1");

    let second_pool = WeightedFloor::new();
    let other: Vec<DestinationId> = (0..3)
        .filter_map(|_| second_pool.take_turn(&members))
        .collect();
    let expected_other: Vec<DestinationId> =
        [0, 1, 0].into_iter().map(DestinationId::new).collect();
    assert_eq!(other, expected_other);
}

/// A pool the floor has never seen still rotates from a clean slate, and seeing it does not disturb
#[test]
fn a_new_pool_starts_its_own_rotation_without_touching_an_existing_one() {
    let (a, b) = (WeightedFloor::new(), WeightedFloor::new());
    let members = offered(3);

    let first = a.take_turn(&members);
    b.take_turn(&members);
    b.take_turn(&members);
    let second = a.take_turn(&members);

    assert_eq!(first, Some(DestinationId::new(0)));
    assert_eq!(
        second,
        Some(DestinationId::new(1)),
        "pool a's rotation carried on from where it was, whatever pool b did"
    );
}

/// The membership with the blocklist applied is read on every hop of every walk, and the pool that
#[test]
fn an_unblocked_pools_membership_is_borrowed_not_copied() {
    use crate::member_set::{Member, MemberSet};
    let members = vec![
        Member::new(DestinationId::new(0), "a", 1),
        Member::new(DestinationId::new(1), "b", 1),
    ];
    let pool = MemberSet::new("p", members.clone());
    assert!(
        std::ptr::eq(pool.members(), pool.admissible_members()),
        "an empty blocklist has nothing to filter, so nothing is copied"
    );
    assert_eq!(pool.admissible_members(), members.as_slice());

    // A blocklist that names no member of the pool copies nothing either.
    let mut stranger = MemberSet::new("p", members.clone());
    stranger.set_failover(crate::member_set::Failover {
        exclusions: vec!["elsewhere".to_string()],
        ..crate::member_set::Failover::default()
    });
    assert!(std::ptr::eq(
        stranger.members(),
        stranger.admissible_members()
    ));
    assert_eq!(stranger.admissible_members(), members.as_slice());

    let mut blocked = MemberSet::new("p", members);
    blocked.set_failover(crate::member_set::Failover {
        exclusions: vec!["b".to_string()],
        ..crate::member_set::Failover::default()
    });
    let admissible = blocked.admissible_members();
    assert!(
        !std::ptr::eq(blocked.members(), blocked.admissible_members()),
        "a real blocklist yields a filtered membership of its own"
    );
    assert_eq!(
        admissible
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["a"]
    );
}

#[test]
fn replacing_members_reapplies_the_configured_exclusions_in_order() {
    use crate::member_set::{Failover, Member, MemberSet};
    let member = |i, name: &str| Member::new(DestinationId::new(i), name, 1);
    let mut set = MemberSet::new("p", vec![member(1, "old"), member(2, "blocked")]);
    set.set_failover(Failover {
        exclusions: vec!["blocked".into()],
        ..Failover::default()
    });
    set.edit_members(|members| {
        *members = vec![
            member(4, "second"),
            member(2, "blocked"),
            member(3, "first"),
        ]
    });
    let names = |members: &[Member]| {
        members
            .iter()
            .map(|m| m.name.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(set.members()), ["second", "blocked", "first"]);
    assert_eq!(names(set.admissible_members()), ["second", "first"]);
}
