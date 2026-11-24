// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A member's capacities (1.6 growth, plane W_NEEDS): read from its operator's `capacity.<name>=<decimal>`
//! tags, compared with a plane's needs by name, opaque to core.

use crate::member_set::Member;
use crate::ports::DestinationId;

fn member(tags: &[&str]) -> Result<Member, String> {
    Member::new(DestinationId::new(1), "m", 1).with_capacity_tags(tags.iter().copied())
}

#[test]
fn a_member_carries_the_capacities_its_tags_state_and_reads_no_other_tag() {
    let m = member(&[
        "opus",
        "capacity.window=128000",
        "capacity.depth.max=3",
        "tier",
    ])
    .unwrap();
    assert_eq!(
        *m.capacity,
        std::collections::BTreeMap::from([
            (Box::from("window"), 128_000),
            (Box::from("depth.max"), 3)
        ])
    );
    assert!(m.carries("window", 128_000), "at the capacity is enough");
    assert!(m.carries("window", 0));
    assert!(!m.carries("window", 128_001));
    assert!(m.carries("depth.max", 3));
    assert!(
        !m.carries("depth", 1),
        "a name it does not carry never meets a need"
    );
    let untagged = member(&["opus"]).unwrap();
    assert!(untagged.capacity.is_empty());
    assert!(!untagged.carries("window", 0));
}

#[test]
fn a_capacity_tag_of_any_other_shape_or_a_name_stated_twice_is_refused() {
    for bad in [
        "capacity.window",
        "capacity.window=",
        "capacity.=5",
        "capacity.Window=5",
        "capacity.9w=5",
        "capacity.window=+5",
        "capacity.window=-5",
        "capacity.window=5k",
        "capacity.window=18446744073709551616",
    ] {
        assert!(member(&[bad]).is_err(), "{bad}");
    }
    let long = format!("capacity.{}=1", "a".repeat(65));
    assert!(member(&[&long]).is_err(), "a name past 64 bytes");
    let twice = member(&["capacity.window=1", "capacity.window=2"]).unwrap_err();
    assert!(twice.contains("stated twice"), "{twice}");
}
