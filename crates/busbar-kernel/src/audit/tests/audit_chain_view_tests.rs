// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HA: every node writes its own admin audit chain. `GET /audit` without `chain=` is the fleet
//! view (every chain merged by time); with `chain=` it is that one chain in `seq` order, the exact
//! feed; every page names each chain it holds.

use super::*;

fn row(chain: &str, seq: u64, at_ms: u64, action: &str) -> AuditEntry {
    AuditEntry {
        chain: chain.into(),
        seq,
        ts: at_ms / 1000,
        at_ms: Some(at_ms),
        action: action.into(),
        resource: "r".into(),
        outcome: "applied".into(),
        principal: "test".into(),
        hash: format!("{chain}-{seq}"),
        prev_hash: if seq == 1 {
            String::new()
        } else {
            format!("{chain}-{}", seq - 1)
        },
        scheme: crate::audit_ring::AUDIT_SCHEME_ROW4,
        ..Default::default()
    }
}

fn push(log: &PlaneAuditLog, entry: AuditEntry) {
    let chain = entry.chain.clone();
    log.push_entry(entry, &chain, Vec::new(), false);
}

/// Node A wrote at 1000 and 3000 ms, node B at 2000 and 4000 ms.
fn two_nodes() -> PlaneAuditLog {
    let log = PlaneAuditLog::new();
    push(&log, row("node_b", 2, 4000, "b.second"));
    push(&log, row("node_a", 1, 1000, "a.first"));
    push(&log, row("node_b", 1, 2000, "b.first"));
    push(&log, row("node_a", 2, 3000, "a.second"));
    log
}

fn actions(page: &crate::audit_ring::AuditPage) -> Vec<&str> {
    page.items.iter().map(|e| e.action.as_str()).collect()
}

#[test]
fn the_fleet_view_merges_every_chain_by_time_and_names_each_chain() {
    let log = two_nodes();
    let asc = log
        .list_after(&AuditQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        actions(&asc),
        ["a.first", "b.first", "a.second", "b.second"]
    );
    assert!(
        !asc.complete,
        "a time-ordered view of several chains never proves it is caught up"
    );
    let spans: Vec<(&str, &str, &str, &str, &str)> = asc
        .chains
        .iter()
        .map(|s| {
            (
                s.chain.as_str(),
                s.retained_from.as_str(),
                s.retained_to.as_str(),
                s.retained_count.as_str(),
                s.head_hash.as_str(),
            )
        })
        .collect();
    assert_eq!(
        spans,
        [
            ("node_a", "1", "2", "2", "node_a-2"),
            ("node_b", "1", "2", "2", "node_b-2")
        ]
    );
    let desc = log
        .list_after(&AuditQuery {
            descending: true,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        actions(&desc),
        ["b.second", "a.second", "b.first", "a.first"]
    );
}

#[test]
fn a_fleet_cursor_resumes_strictly_after_its_position() {
    let log = two_nodes();
    let first = log
        .list_after(&AuditQuery {
            limit: 2,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(actions(&first), ["a.first", "b.first"]);
    assert!(first.truncated);
    let cursor = first.last_position.clone().unwrap();
    let key = cursor.key();
    assert_eq!(
        crate::audit_ring::AuditPosition::parse(&key),
        Some(cursor.clone()),
        "the cursor key round-trips"
    );
    let rest = log
        .list_after(&AuditQuery {
            after: Some(cursor),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(actions(&rest), ["a.second", "b.second"]);
}

#[test]
fn one_chain_is_read_in_seq_order_and_proves_it_is_caught_up() {
    let log = PlaneAuditLog::new();
    // The node's clock stepped back between its two rows: its chain is still read by `seq`.
    push(&log, row("node_a", 1, 5000, "a.first"));
    push(&log, row("node_a", 2, 1000, "a.second"));
    push(&log, row("node_b", 1, 3000, "b.first"));
    let chain = log
        .list_after(&AuditQuery {
            chain: Some("node_a"),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(actions(&chain), ["a.first", "a.second"]);
    assert!(chain.complete, "one chain read to its tail is caught up");
    assert_eq!(chain.chains.len(), 1, "the page names only the chain read");
    assert_eq!(chain.retained_from.as_deref(), Some("1"));
    assert_eq!(chain.retained_to.as_deref(), Some("2"));
    let after_first = log
        .list_after(&AuditQuery {
            chain: Some("node_a"),
            after: Some(crate::audit_ring::AuditPosition {
                chain: "node_a".into(),
                seq: 1,
                ..Default::default()
            }),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        actions(&after_first),
        ["a.second"],
        "a one-chain cursor resumes by seq, whatever the clock said"
    );
}

#[test]
fn a_gap_inside_a_chain_shows_in_its_span() {
    let log = PlaneAuditLog::new();
    push(&log, row("node_a", 1, 1000, "a.1"));
    push(&log, row("node_a", 3, 3000, "a.3"));
    let page = log
        .list_after(&AuditQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    let span = &page.chains[0];
    assert_eq!(
        (
            span.retained_from.as_str(),
            span.retained_to.as_str(),
            span.retained_count.as_str()
        ),
        ("1", "3", "2"),
        "two records retained over three positions: one is missing"
    );
}

#[test]
fn rows_purged_below_an_unread_position_expire_the_cursor() {
    // Sorted by (chain, seq), as the Store read sorts them. Age retention removed node A's seq 1.
    let rows = vec![
        row("node_a", 2, 2000, "a.2"),
        row("node_a", 3, 4000, "a.3"),
        row("node_b", 1, 1000, "b.1"),
    ];
    let placed = place(&rows);
    let at = |chain: &str, seq: u64, at_ms: u64| crate::audit_ring::AuditPosition {
        at_ms,
        chain: chain.into(),
        seq,
        fork_hash: None,
        fleet_resume: None,
    };
    assert_eq!(
        purged_past(&placed, &at("node_a", 1, 500), None),
        None,
        "the reader read node A up to seq 1: nothing it had not read was purged"
    );
    let b1 = placed[2].position();
    assert_eq!(b1, at("node_b", 1, 1000));
    assert_eq!(
        purged_past(&placed, &b1, None),
        Some(b1.before()),
        "a reader on node B's chain, below node A's oldest retained row, cannot show it read node A's purged rows: restart at the oldest row"
    );
    assert_eq!(
        purged_past(&placed, &placed[1].position(), None),
        None,
        "a reader past node A's oldest retained row lost nothing"
    );
    let start = crate::audit_ring::AuditPosition::default();
    assert_eq!(
        purged_past(&placed, &start, Some("node_a")),
        Some(at("node_a", 1, 2000)),
        "one chain: a cursor below its oldest retained seq lost rows"
    );
    assert_eq!(
        purged_past(&placed, &start, Some("node_b")),
        None,
        "node B's chain is whole from seq 1"
    );
}

#[test]
fn unequal_forks_keep_store_order_and_scoped_cursor_order() {
    let log = PlaneAuditLog::new();
    let fork = |hash: &str, at_ms, action: &str| {
        let mut entry = row("node_a", 1, at_ms, action);
        entry.hash = hash.into();
        entry
    };
    let middle = fork("m", 1000, "a.middle");
    let second = fork("z", 1000, "a.second");
    let successor = row("node_a", 2, 1500, "a.next");
    let unrelated = row("node_b", 1, 2000, "b.first");
    for entry in [&middle, &second, &successor, &unrelated] {
        push(&log, entry.clone());
    }

    let initial = AuditQuery {
        limit: 1,
        ..Default::default()
    };
    let fleet_cursor = log.list_after(&initial).unwrap().last_position.unwrap();
    let chain_cursor = log
        .list_after(&AuditQuery {
            chain: Some("node_a"),
            ..initial
        })
        .unwrap()
        .last_position
        .unwrap();
    assert_eq!(fleet_cursor.fork_hash.as_deref(), Some("m"));
    assert_eq!(chain_cursor.fork_hash.as_deref(), Some("m"));

    let earlier = fork("a", 5000, "a.earlier");
    let later = fork("zz", 9000, "a.later");
    log.push_entry(earlier.clone(), "node_a", Vec::new(), true);
    log.push_entry(later.clone(), "node_a", Vec::new(), true);

    let rows = [earlier, middle, second, later, successor, unrelated];
    let query = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let store = page_of(place(&rows), &query);
    let ring = log.list_after(&query).unwrap();
    assert_eq!(ring.positions, store.positions);
    assert_eq!(
        actions(&ring),
        [
            "b.first",
            "a.earlier",
            "a.middle",
            "a.second",
            "a.later",
            "a.next"
        ]
    );
    assert_eq!(
        ring.positions.iter().map(|p| p.at_ms).collect::<Vec<_>>(),
        [2000, 5000, 5000, 5000, 9000, 9000]
    );

    let fleet = log
        .list_after(&AuditQuery {
            after: Some(fleet_cursor),
            ..query
        })
        .unwrap();
    // The fleet cursor is at-least-once and never skips: the re-placed cursor row may repeat, and
    // b.first, placed between the cursor's instant and the re-placed rows, is not passed over.
    assert_eq!(
        actions(&fleet),
        [
            "b.first",
            "a.earlier",
            "a.middle",
            "a.second",
            "a.later",
            "a.next"
        ],
        "fleet time moved: every row placed after the cursor's instant is served"
    );
    let scoped = log
        .list_after(&AuditQuery {
            chain: Some("node_a"),
            after: Some(chain_cursor),
            ..query
        })
        .unwrap();
    assert_eq!(actions(&scoped), ["a.second", "a.later", "a.next"]);
}

/// Store paging, as `list_after_store` pages a Store read: rows sorted by (chain, seq, hash), placed,
/// then one keyset page strictly after `after`.
fn store_page(rows: &[AuditEntry], query: &AuditQuery<'_>) -> crate::audit_ring::AuditPage {
    let mut rows = rows.to_vec();
    rows.sort_by(|a, b| (&a.chain, a.seq, &a.hash).cmp(&(&b.chain, b.seq, &b.hash)));
    page_of(place(&rows), query)
}

/// AUDIT-RING-AND-SPEND-BUDGET: the fleet cursor is at-least-once and never skips; the chain cursor
/// delivers exactly once. A fork of an already-read seq restored after a reader took its cursor,
/// stamped below that cursor (or, in the chain view, hashed below the cursor's fork), must still
/// reach the reader holding the cursor.
#[test]
fn a_restored_late_fork_below_a_served_cursor_is_never_skipped_by_store_paging() {
    let fork = |hash: &str, at_ms, action: &str| {
        let mut entry = row("node_a", 1, at_ms, action);
        entry.hash = hash.into();
        entry
    };
    // The line the readers read is anchored on the hash chain: seq 2 links to the seq 1 row `m`.
    let mut next = row("node_a", 2, 1500, "a.next");
    next.prev_hash = "m".into();
    let served = vec![
        fork("m", 1000, "a.middle"),
        next,
        row("node_b", 1, 2000, "b.first"),
    ];
    let all = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let fleet_cursor = store_page(&served, &all).last_position.unwrap();
    let chain_cursor = store_page(
        &served,
        &AuditQuery {
            chain: Some("node_a"),
            ..all
        },
    )
    .last_position
    .unwrap();
    assert_eq!(
        fleet_cursor.chain, "node_b",
        "the fleet reader has read all three"
    );
    assert_eq!(
        chain_cursor.seq, 2,
        "the chain reader has read node_a to seq 2"
    );

    // A late fork of node_a seq 1, restored after both reads, stamped below the fleet cursor and
    // hashed below the served fork.
    let mut restored = served.clone();
    restored.push(fork("a", 500, "a.earlier"));

    let fleet = store_page(
        &restored,
        &AuditQuery {
            after: Some(fleet_cursor),
            ..all
        },
    );
    assert!(
        actions(&fleet).contains(&"a.earlier"),
        "the fleet cursor skipped a restored late fork: {:?}",
        actions(&fleet)
    );

    let chain = store_page(
        &restored,
        &AuditQuery {
            chain: Some("node_a"),
            after: Some(chain_cursor),
            ..all
        },
    );
    assert_eq!(
        actions(&chain),
        ["a.earlier"],
        "the chain cursor delivers the restored fork exactly once"
    );
}

#[test]
fn stored_page_uses_the_scoped_position_from_a_ring_restart() {
    let rows = vec![
        row("node_a", 3, 3000, "a.3"),
        row("node_a", 4, 4000, "a.4"),
        row("node_b", 1, 9000, "b.1"),
    ];
    let placed = place(&rows);
    let mut restart = placed[0].position().before();
    restart.fleet_resume = Some(Box::new(placed[2].position()));
    let resumed = AuditPosition::parse(&restart.key()).unwrap();
    assert_eq!(resumed, restart);
    assert_eq!(purged_past(&placed, &resumed, Some("node_a")), None);
    let page = page_of(
        placed,
        &AuditQuery {
            after: Some(resumed),
            chain: Some("node_a"),
            limit: 10,
            ..Default::default()
        },
    );
    assert_eq!(actions(&page), ["a.3", "a.4"]);
    assert!(page.last_position.unwrap().fleet_resume.is_none());
}

#[test]
fn a_chain_keeps_seq_order_in_the_fleet_view_when_its_clock_steps_back() {
    let rows = vec![
        row("node_a", 1, 5000, "a.first"),
        row("node_a", 2, 1000, "a.second"),
        row("node_b", 1, 3000, "b.first"),
    ];
    let page = page_of(
        place(&rows),
        &AuditQuery {
            limit: 10,
            ..Default::default()
        },
    );
    assert_eq!(
        actions(&page),
        ["b.first", "a.first", "a.second"],
        "a.second is placed at its chain's running instant (5000), never before a.first"
    );
}

#[test]
fn a_position_key_refuses_anything_else() {
    for bad in [
        "",
        "12",
        "1.admin.2",
        "00000000000000000001.admin",
        "0000000000000000000x.admin.00000000000000000001",
    ] {
        assert_eq!(
            crate::audit_ring::AuditPosition::parse(bad),
            None,
            "{bad:?}"
        );
    }
}

#[test]
fn tied_positions_page_in_both_directions_and_legacy_cursors_skip_the_sequence() {
    let mut rows = vec![
        row("node.a", 1, 1200, "fork.a"),
        row("node.a", 1, 1200, "fork.b"),
        row("node.a", 2, 1201, "next"),
    ];
    rows[0].hash = "first".into();
    rows[1].hash = "second".into();
    for chain in [Some("node.a"), None] {
        for descending in [false, true] {
            let mut cursor = None;
            let mut seen = Vec::new();
            loop {
                let page = page_of(
                    place(&rows),
                    &AuditQuery {
                        after: cursor,
                        chain,
                        descending,
                        limit: 1,
                        ..Default::default()
                    },
                );
                if page.items.is_empty() {
                    break;
                }
                seen.push(page.items[0].action.clone());
                let next = page.last_position.unwrap();
                cursor = AuditPosition::parse(&next.key());
                assert_eq!(cursor.as_ref(), Some(&next));
                assert!(seen.len() <= rows.len());
            }
            let mut expected = vec!["fork.a", "fork.b", "next"];
            if descending {
                expected.reverse();
            }
            assert_eq!(seen, expected);
        }
        let old = AuditPosition::parse("00000000000000001200.node.a.00000000000000000001").unwrap();
        let page = page_of(
            place(&rows),
            &AuditQuery {
                after: Some(old),
                chain,
                limit: 10,
                ..Default::default()
            },
        );
        assert_eq!(actions(&page), ["next"]);
    }
}
