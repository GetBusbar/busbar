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
        evidence: None,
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
    // The fork restored at the cursor's seq with a lower hash arrived behind the chain cursor: it is
    // served first, flagged late, never skipped (M6-audit-late-fork; review point 9 approves this).
    assert_eq!(
        actions(&scoped),
        ["a.earlier", "a.second", "a.later", "a.next"]
    );
    assert_eq!(scoped.late_rows, "1");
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

/// The node_a line `m` (seq 1) <- seq 2 and node_b seq 1, as the ring holds them: every row a
/// reader taking a cursor now has read.
fn line_log() -> PlaneAuditLog {
    let log = PlaneAuditLog::new();
    let mut first = row("node_a", 1, 1000, "a.middle");
    first.hash = "m".into();
    let mut next = row("node_a", 2, 1500, "a.next");
    next.prev_hash = "m".into();
    for entry in [first, next, row("node_b", 1, 2000, "b.first")] {
        push(&log, entry);
    }
    log
}

fn fork_of_seq_1(hash: &str, at_ms: u64, action: &str) -> AuditEntry {
    let mut entry = row("node_a", 1, at_ms, action);
    entry.hash = hash.into();
    entry
}

/// Reads `query` from `after` until a page comes back empty: every page in order. Panics if the
/// reader does not finish within `max_pages`.
fn read_to_end(
    mut read: impl FnMut(Option<AuditPosition>) -> crate::audit_ring::AuditPage,
    after: Option<AuditPosition>,
    max_pages: usize,
) -> Vec<crate::audit_ring::AuditPage> {
    let mut cursor = after;
    let mut pages = Vec::new();
    loop {
        assert!(
            pages.len() < max_pages,
            "the reader did not reach the end in {max_pages} pages"
        );
        let page = read(cursor.clone());
        if page.items.is_empty() {
            return pages;
        }
        cursor = page.last_position.clone();
        assert!(cursor.is_some(), "a page with rows names where to resume");
        pages.push(page);
    }
}

/// Every row in `want` is in the union of `pages`, and a row served twice is served identically.
fn assert_union_holds(pages: &[crate::audit_ring::AuditPage], want: &[AuditEntry]) {
    let mut seen: std::collections::HashMap<(String, u64, String), String> =
        std::collections::HashMap::new();
    for item in pages.iter().flat_map(|page| &page.items) {
        let key = (item.chain.clone(), item.seq, item.hash.clone());
        let bytes = format!("{item:?}");
        if let Some(first) = seen.insert(key.clone(), bytes.clone()) {
            assert_eq!(first, bytes, "a repeated row is byte-identical: {key:?}");
        }
    }
    let absent: Vec<_> = want
        .iter()
        .filter(|row| !seen.contains_key(&(row.chain.clone(), row.seq, row.hash.clone())))
        .map(|row| row.action.clone())
        .collect();
    assert!(absent.is_empty(), "rows absent from every page: {absent:?}");
}

/// Designer ruling (M6-audit-late-fork, digest form): a fork that arrives behind a cursor already
/// handed out is delivered on the reader's next page, through the shipped ring read path, in both
/// views; reading on from that page's cursor serves nothing more (the chain view exactly once).
#[test]
fn a_fork_arriving_behind_a_ring_cursor_is_delivered_on_the_next_page() {
    let log = line_log();
    let all = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let scoped = AuditQuery {
        chain: Some("node_a"),
        after: None,
        ..all
    };
    let fleet_cursor = log.list_after(&all).unwrap().last_position.unwrap();
    let chain_cursor = log.list_after(&scoped).unwrap().last_position.unwrap();
    assert_eq!(fleet_cursor.chain, "node_b");
    assert_eq!(chain_cursor.seq, 2);

    log.push_entry(
        fork_of_seq_1("a", 500, "a.earlier"),
        "node_a",
        Vec::new(),
        true,
    );

    for (query, cursor) in [(&all, fleet_cursor), (&scoped, chain_cursor)] {
        let view = if query.chain.is_some() {
            "chain"
        } else {
            "fleet"
        };
        let next = log
            .list_after(&AuditQuery {
                after: Some(cursor),
                ..*query
            })
            .unwrap();
        assert_eq!(
            actions(&next),
            ["a.earlier"],
            "{view}: the late fork is the next page"
        );
        assert!(
            next.late && next.late_rows == "1" && !next.overflow,
            "{view}: the page is flagged late"
        );
        let after = log
            .list_after(&AuditQuery {
                after: next.last_position.clone(),
                ..*query
            })
            .unwrap();
        assert!(
            after.items.is_empty(),
            "{view}: the late fork is served once: {:?}",
            actions(&after)
        );
        assert!(!after.late);
    }
}

/// The fleet cursor never skips a late arrival of any kind: a lagging node's next row and a whole
/// chain stamped below the cursor reach the reader holding it.
#[test]
fn late_rows_and_a_late_chain_behind_a_fleet_cursor_are_delivered() {
    let log = line_log();
    let all = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let cursor = log.list_after(&all).unwrap().last_position.unwrap();
    push(&log, row("node_a", 3, 100, "a.3"));
    push(&log, row("node_c", 1, 100, "c.1"));
    push(&log, row("node_c", 2, 200, "c.2"));
    let next = log
        .list_after(&AuditQuery {
            after: Some(cursor),
            ..all
        })
        .unwrap();
    assert_eq!(actions(&next), ["a.3", "c.1", "c.2"]);
    assert!(next.late && next.late_rows == "3");
    let after = log
        .list_after(&AuditQuery {
            after: next.last_position.clone(),
            ..all
        })
        .unwrap();
    assert!(after.items.is_empty(), "{:?}", actions(&after));
}

/// No cap ends a read in Expired: a reader holding a cursor from before 33 (ring) or 1000 (Store)
/// forks of one seq arrived still reaches the end, every fork is in the union of its pages, and a
/// repeated row is byte-identical.
#[test]
fn a_reader_always_finishes_past_many_late_forks() {
    // The ring, 33 forks, both views.
    let log = line_log();
    let all = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let scoped = AuditQuery {
        chain: Some("node_a"),
        after: None,
        ..all
    };
    let fleet_cursor = log.list_after(&all).unwrap().last_position;
    let chain_cursor = log.list_after(&scoped).unwrap().last_position;
    let forks: Vec<AuditEntry> = (0..33)
        .map(|i| fork_of_seq_1(&format!("f{i:04}"), 500, "a.fork"))
        .collect();
    for fork in &forks {
        log.push_entry(fork.clone(), "node_a", Vec::new(), true);
    }
    for (query, cursor) in [(&all, fleet_cursor), (&scoped, chain_cursor)] {
        let pages = read_to_end(
            |after| log.list_after(&AuditQuery { after, ..*query }).unwrap(),
            cursor,
            50,
        );
        assert_union_holds(&pages, &forks);
        assert!(
            pages.iter().all(|page| page.late) && pages.iter().any(|page| page.overflow),
            "a chain past the fork bound is re-read complete, flagged overflow"
        );
    }

    // The Store, 1000 forks, both views.
    let first = fork_of_seq_1("m", 1000, "a.middle");
    let mut next = row("node_a", 2, 1500, "a.next");
    next.prev_hash = "m".into();
    let mut rows = vec![first, next, row("node_b", 1, 2000, "b.first")];
    let all = AuditQuery {
        limit: 100,
        ..Default::default()
    };
    let scoped = AuditQuery {
        chain: Some("node_a"),
        after: None,
        ..all
    };
    let fleet_cursor = store_page(&rows, &all).last_position;
    let chain_cursor = store_page(&rows, &scoped).last_position;
    let forks: Vec<AuditEntry> = (0..1000)
        .map(|i| fork_of_seq_1(&format!("f{i:04}"), 500, "a.fork"))
        .collect();
    rows.extend(forks.iter().cloned());
    for (query, cursor) in [(&all, fleet_cursor), (&scoped, chain_cursor)] {
        let pages = read_to_end(
            |after| store_page(&rows, &AuditQuery { after, ..*query }),
            cursor,
            50,
        );
        assert_union_holds(&pages, &forks);
        assert!(
            pages.iter().all(|page| page.late) && pages.iter().any(|page| page.overflow),
            "a chain past the fork bound is re-read complete, flagged overflow"
        );
    }
}

/// A re-read is resumable and batches arrivals: a fork that arrives below a running re-read's
/// marker is served by exactly one further pass, never skipped, and the reader still finishes.
#[test]
fn a_fork_arriving_below_a_running_reread_is_served_by_one_more_pass() {
    let log = line_log();
    let scoped = AuditQuery {
        chain: Some("node_a"),
        limit: 1,
        ..Default::default()
    };
    let mut cursor = log
        .list_after(&AuditQuery {
            limit: 10,
            chain: Some("node_a"),
            ..Default::default()
        })
        .unwrap()
        .last_position;
    let forks: Vec<AuditEntry> = ["b", "c", "d", "a"]
        .iter()
        .map(|hash| fork_of_seq_1(hash, 500, &format!("a.fork.{hash}")))
        .collect();
    for fork in &forks[..3] {
        log.push_entry(fork.clone(), "node_a", Vec::new(), true);
    }
    let mut pages = Vec::new();
    loop {
        assert!(pages.len() < 20, "the reader did not finish");
        let page = log
            .list_after(&AuditQuery {
                after: cursor.clone(),
                ..scoped
            })
            .unwrap();
        if page.items.is_empty() {
            break;
        }
        assert!(page.late, "every row here arrived behind the cursor");
        cursor = page.last_position.clone();
        // The first fork is served; the fourth arrives below the re-read's marker.
        if pages.is_empty() {
            assert_eq!(actions(&page), ["a.fork.b"]);
            log.push_entry(forks[3].clone(), "node_a", Vec::new(), true);
        }
        pages.push(page);
    }
    assert_union_holds(&pages, &forks);
    let served: Vec<&str> = pages.iter().flat_map(|page| actions(page)).collect();
    assert_eq!(
        served,
        ["a.fork.b", "a.fork.c", "a.fork.d", "a.fork.a", "a.fork.b", "a.fork.c", "a.fork.d"],
        "one pass, then one more over every fork for the fork that arrived below its marker"
    );
}

/// A v4 key round-trips its evidence exactly, a position without evidence is minted saying nothing
/// is behind it (keys from before v4 are refused: Designer 2 CHANGE 13:28), and an edited v4 key is
/// refused, never interpreted.
#[test]
fn a_v4_cursor_round_trips_and_an_edited_one_is_refused() {
    use crate::audit::cursor::{ChainEvidence, CursorEvidence, ForkPass, Segment};
    let evidence = CursorEvidence {
        chains: vec![
            ChainEvidence {
                chain: "node_a".into(),
                segments: vec![
                    Segment {
                        head: crate::audit::cursor::row_tag("m"),
                        floor: 1,
                    },
                    Segment {
                        head: crate::audit::cursor::row_tag("k"),
                        floor: 300,
                    },
                ],
                forks: 2,
                digest: [7; 16],
                pass: Some(ForkPass {
                    marker: Some((1, "b".into())),
                    forks: 1,
                    digest: [9; 16],
                    overflow: true,
                }),
            },
            ChainEvidence {
                chain: "node_b".into(),
                ..ChainEvidence::default()
            },
        ],
    };
    let position = AuditPosition {
        at_ms: 2000,
        chain: "node_b".into(),
        seq: 1,
        fork_hash: Some("h".into()),
        fleet_resume: None,
        evidence: Some(Box::new(evidence)),
    };
    let key = position.key();
    assert!(key.starts_with("v4:"), "{key}");
    assert!(
        key[3..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "base64url once: {key}"
    );
    assert_eq!(AuditPosition::parse(&key), Some(position.clone()));
    let plain = AuditPosition {
        evidence: None,
        ..position.clone()
    };
    assert_eq!(
        AuditPosition::parse(&plain.key()),
        Some(AuditPosition {
            evidence: Some(Box::default()),
            ..plain
        })
    );
    let mut edited = key.clone().into_bytes();
    let last = edited.len() - 5;
    edited[last] = if edited[last] == b'A' { b'B' } else { b'A' };
    let edited = String::from_utf8(edited).unwrap();
    assert_eq!(AuditPosition::parse(&edited), None, "{edited}");
    assert_eq!(AuditPosition::parse(&format!("{key}A")), None);
    assert_eq!(AuditPosition::parse("v4:"), None);
}

/// Counter cells by `name{labels}`, for `metrics::with_local_recorder`.
#[derive(Default)]
struct Counters(
    std::sync::Mutex<
        std::collections::BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicU64>>,
    >,
);

impl Counters {
    fn series(&self, name: &str) -> Vec<(String, u64)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(series, _)| series.starts_with(&format!("{name}{{")))
            .map(|(series, n)| (series.clone(), n.load(std::sync::atomic::Ordering::Relaxed)))
            .collect()
    }
}

impl metrics::Recorder for Counters {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = std::sync::Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Review test 10: one late row served counts one in `busbar_audit_late_rows_served_total`, under
/// the closed `view` label alone (no chain, node, hash or caller data in labels).
#[test]
fn serving_a_late_row_counts_it_by_view_only() {
    let log = line_log();
    let all = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let scoped = AuditQuery {
        chain: Some("node_a"),
        after: None,
        ..all
    };
    let fleet_cursor = log.list_after(&all).unwrap().last_position;
    let chain_cursor = log.list_after(&scoped).unwrap().last_position;
    log.push_entry(
        fork_of_seq_1("a", 500, "a.earlier"),
        "node_a",
        Vec::new(),
        true,
    );
    let counters = Counters::default();
    metrics::with_local_recorder(&counters, || {
        for (query, cursor) in [(&all, fleet_cursor), (&scoped, chain_cursor)] {
            let page = log
                .list_after(&AuditQuery {
                    after: cursor,
                    ..*query
                })
                .unwrap();
            assert_eq!(actions(&page), ["a.earlier"]);
        }
    });
    assert_eq!(
        counters.series("busbar_audit_late_rows_served_total"),
        [
            (
                "busbar_audit_late_rows_served_total{view=chain}".to_owned(),
                1
            ),
            (
                "busbar_audit_late_rows_served_total{view=fleet}".to_owned(),
                1
            ),
        ]
    );
}

/// The ruling's keyed check: a v4 key edited and re-sealed with the public digest (anyone can
/// compute a SHA-256) is refused; only the node's key seals a cursor it accepts.
#[test]
fn a_v4_key_resealed_after_an_edit_is_refused() {
    use base64::Engine as _;
    let log = line_log();
    let cursor = log
        .list_after(&AuditQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .last_position
        .unwrap();
    let key = cursor.key();
    let b64 = key
        .strip_prefix("v4:")
        .expect("an ascending page mints a v4 key");
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut bytes = engine.decode(b64).unwrap();
    // The position's seq digits: `...node_b.00000000000000000001`; make it seq 7.
    let seq_at = bytes
        .windows(8)
        .position(|w| w == b"node_b.0")
        .expect("the position's key text")
        + 7
        + 19;
    assert_eq!(bytes[seq_at], b'1');
    bytes.truncate(bytes.len() - 4);
    bytes[seq_at] = b'7';
    let check = crate::hashing::Sha256::digest(&bytes);
    bytes.extend_from_slice(&check[..4]);
    let forged = format!("v4:{}", engine.encode(&bytes));
    assert_eq!(
        AuditPosition::parse(&forged),
        None,
        "an edited cursor is refused, never interpreted"
    );
    assert_eq!(AuditPosition::parse(&key), Some(cursor));
}

/// Ruling (c): a cursor is bound to the reader scope it was minted for, and survives a signing-key
/// rotation (a node keeps accepting the cursor keys of the signing keys before it).
#[test]
fn a_v4_key_is_bound_to_its_scope_and_survives_a_key_rotation() {
    let log = line_log();
    let cursor = log
        .list_after(&AuditQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .last_position
        .unwrap();
    let key = cursor.key_in("audit.0123456789abcdef");
    assert_eq!(
        AuditPosition::parse_in(&key, "audit.0123456789abcdef"),
        Some(cursor.clone())
    );
    assert_eq!(
        AuditPosition::parse_in(&key, "audit.fedcba9876543210"),
        None
    );
    assert_eq!(
        AuditPosition::parse(&key),
        None,
        "the unscoped read refuses it"
    );
    let mut material = [0u8; 32];
    busbar_contract::crypto::fill(&mut material).unwrap();
    crate::audit::cursor::install_key(&material);
    assert_eq!(
        AuditPosition::parse_in(&key, "audit.0123456789abcdef"),
        Some(cursor.clone()),
        "a cursor minted before the rotation is still accepted"
    );
    let rekeyed = cursor.key_in("audit.0123456789abcdef");
    assert_ne!(rekeyed, key, "the new key mints");
    assert_eq!(
        AuditPosition::parse_in(&rekeyed, "audit.0123456789abcdef"),
        Some(cursor)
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
    // Minted, a restart position says nothing is behind it (one cursor format, v4).
    assert_eq!(
        resumed,
        AuditPosition {
            evidence: Some(Box::default()),
            ..restart
        }
    );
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
                // Every cursor is minted v4: one without evidence (a descending page's) comes
                // back saying nothing is behind it.
                let minted = AuditPosition {
                    evidence: Some(next.evidence.clone().unwrap_or_default()),
                    ..next.clone()
                };
                assert_eq!(cursor.as_ref(), Some(&minted));
                assert!(seen.len() <= rows.len());
            }
            let mut expected = vec!["fork.a", "fork.b", "next"];
            if descending {
                expected.reverse();
            }
            assert_eq!(seen, expected);
        }
        // A key of the form from before v4 is refused (Designer 2 CHANGE 13:28: one cursor
        // format); a position without a fork hash, built inside a read, still skips the sequence.
        assert_eq!(
            AuditPosition::parse("00000000000000001200.node.a.00000000000000000001"),
            None
        );
        let old = AuditPosition {
            at_ms: 1200,
            chain: "node.a".into(),
            seq: 1,
            ..AuditPosition::default()
        };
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

/// Designer 2 CHANGE (13:28) point 1: there is one cursor format. A hand-made key of any form from
/// before v4 (a bare position, one with a fork hash, a scoped restart) carries no tag, so it is
/// refused under every scope, never accepted unauthenticated; and every position the server hands
/// out (a mid-page row position, a restart position) is minted as a tagged v4 key that it accepts.
#[test]
fn a_cursor_from_before_v4_is_refused_and_every_minted_cursor_is_v4() {
    let scope = "audit.0123456789abcdef";
    let v1 = format!("{:020}.node_b.{:020}", 2000, 1);
    let legacy = [
        ("v1", v1.clone()),
        ("v2", format!("v2:{v1}:{}", hex::encode("h"))),
        (
            "v3",
            format!("v3:{}:{}", hex::encode(&v1), hex::encode(&v1)),
        ),
    ];
    for (form, key) in &legacy {
        assert_eq!(
            AuditPosition::parse_in(key, scope),
            None,
            "a {form} key is refused: {key}"
        );
        assert_eq!(
            AuditPosition::parse(key),
            None,
            "a {form} key is refused unscoped: {key}"
        );
    }

    let log = line_log();
    let page = log
        .list_after(&AuditQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.positions.len(), 3);
    let placed: Vec<AuditEntry> = [5u64, 6, 7]
        .iter()
        .map(|&seq| row("node_a", seq, seq * 1000, "a"))
        .collect();
    let placed = place(&placed);
    let restart = purged_past(&placed, &at_position("node_a", 2, 2000), None)
        .expect("rows below the oldest retained were purged");
    for (what, position) in [
        ("a mid-page row position", &page.positions[0]),
        ("a restart position", &restart),
    ] {
        let key = position.key_in(scope);
        assert!(key.starts_with("v4:"), "{what} is minted as v4: {key}");
        let parsed = AuditPosition::parse_in(&key, scope)
            .unwrap_or_else(|| panic!("{what}: the server accepts the cursor it minted"));
        assert!(parsed.evidence.is_some(), "{what} carries its evidence");
    }
}

fn at_position(chain: &str, seq: u64, at_ms: u64) -> AuditPosition {
    AuditPosition {
        at_ms,
        chain: chain.into(),
        seq,
        fork_hash: None,
        fleet_resume: None,
        evidence: None,
    }
}

/// node_a 1,2,3 and 5,6 (4 is committed late, out of order: a gap the cursor recorded), node_c
/// 8,9,10 (7 is committed late, below the bottom of the line the cursor passed), node_b 1 last.
fn gapped_rows() -> (Vec<AuditEntry>, Vec<AuditEntry>) {
    let mut held = Vec::new();
    for seq in [1, 2, 3, 5, 6] {
        held.push(row("node_a", seq, seq * 1000, &format!("a.{seq}")));
    }
    for seq in [8, 9, 10] {
        held.push(row("node_c", seq, seq * 1000, &format!("c.{seq}")));
    }
    held.push(row("node_b", 1, 11_000, "b.1"));
    let late = vec![row("node_a", 4, 4000, "a.4"), row("node_c", 7, 7500, "c.7")];
    (held, late)
}

/// Designer 2 CHANGE (13:28) point 2: a row that arrives behind the cursor ON the line the cursor
/// passed (filling a gap in it, or extending it below its bottom) moves the cursor's evidence, so
/// it is served, flagged late, exactly once: never absorbed into the line and skipped. Both read
/// paths (the ring, and Store paging), both views.
#[test]
fn a_late_row_inside_a_gap_on_the_cursors_line_is_delivered_exactly_once() {
    let (held, late) = gapped_rows();
    let all = AuditQuery {
        limit: 10,
        ..Default::default()
    };
    let views: [(Option<&str>, &[&str]); 3] = [
        (None, &["a.4", "c.7"]),
        (Some("node_a"), &["a.4"]),
        (Some("node_c"), &["c.7"]),
    ];

    // The ring.
    let log = PlaneAuditLog::new();
    for entry in &held {
        push(&log, entry.clone());
    }
    let cursors: Vec<Option<AuditPosition>> = views
        .iter()
        .map(|(chain, _)| {
            log.list_after(&AuditQuery {
                chain: *chain,
                after: None,
                ..all
            })
            .unwrap()
            .last_position
        })
        .collect();
    for entry in &late {
        push(&log, entry.clone());
    }
    for ((chain, want), cursor) in views.iter().zip(cursors) {
        let query = &AuditQuery {
            chain: *chain,
            after: None,
            ..all
        };
        let pages = read_to_end(
            |after| log.list_after(&AuditQuery { after, ..*query }).unwrap(),
            cursor,
            10,
        );
        let served: Vec<&str> = pages.iter().flat_map(|page| actions(page)).collect();
        assert_eq!(
            served, *want,
            "ring {chain:?}: each late row on the line, once"
        );
        assert!(
            pages.iter().all(|page| page.late),
            "ring {chain:?}: flagged late"
        );
    }

    // Store paging.
    let mut rows = held.clone();
    let cursors: Vec<Option<AuditPosition>> = views
        .iter()
        .map(|(chain, _)| {
            store_page(
                &rows,
                &AuditQuery {
                    chain: *chain,
                    after: None,
                    ..all
                },
            )
            .last_position
        })
        .collect();
    rows.extend(late.iter().cloned());
    for ((chain, want), cursor) in views.iter().zip(cursors) {
        let query = &AuditQuery {
            chain: *chain,
            after: None,
            ..all
        };
        let pages = read_to_end(
            |after| store_page(&rows, &AuditQuery { after, ..*query }),
            cursor,
            10,
        );
        let served: Vec<&str> = pages.iter().flat_map(|page| actions(page)).collect();
        assert_eq!(
            served, *want,
            "store {chain:?}: each late row on the line, once"
        );
    }
}

/// The cap a minted cursor key never exceeds: what the `X-Busbar-Cursor` header carries.
const CURSOR_CAP: usize = 64 * 1024;

/// The key the server mints for `position` under `scope`, or `None` where it refuses to mint one.
fn minted(position: &AuditPosition, scope: &str) -> Option<String> {
    position.mint(scope)
}

/// Designer 2 CHANGE (13:28) point 3: the server never mints a cursor it would refuse. Over 2,000
/// chains (each a line and an off-line fork behind the cursor) every key minted on the walk is
/// within the cap and accepted back; where the evidence would not fit, no key is minted at all
/// (the read is refused with its published answer instead).
#[test]
fn a_fleet_cursor_over_2000_chains_never_outgrows_its_cap() {
    let scope = "audit.0123456789abcdef";
    let mut rows = Vec::new();
    for i in 0..2000u64 {
        let chain = format!("node_{i:016x}");
        let mut fork = row(&chain, 1, 2000 + i, "fork");
        fork.hash = format!("{chain}-fork");
        rows.extend([
            row(&chain, 1, 1000 + i, "first"),
            fork,
            row(&chain, 2, 3000 + i, "second"),
        ]);
    }
    let all = AuditQuery {
        limit: 1000,
        ..Default::default()
    };
    let mut after: Option<AuditPosition> = None;
    for _ in 0..20 {
        let page = store_page(
            &rows,
            &AuditQuery {
                after: after.clone(),
                ..all
            },
        );
        if page.items.is_empty() {
            return;
        }
        let at = page.last_position.clone().expect("a page names its cursor");
        let Some(key) = minted(&at, scope) else {
            return;
        };
        assert!(
            key.len() <= CURSOR_CAP,
            "a minted cursor of {} bytes is past its {CURSOR_CAP}-byte cap",
            key.len()
        );
        assert_eq!(
            AuditPosition::parse_in(&key, scope).as_ref(),
            Some(&at),
            "the server accepts every cursor it mints"
        );
        after = Some(at);
    }
    panic!("the walk did not finish");
}

/// Designer 2 CHANGE (13:28) point 3, the worst case: evidence of the largest shape a cursor can
/// carry (every chain with the most runs, the largest counts and floors, a re-read in progress with
/// a marker, overflowed) under the longest position (a fork hash and a fleet restart), over ever
/// more chains. The key minted is always within its cap, or none is minted at all; a key minted
/// reads back exactly.
#[test]
fn the_worst_case_cursor_encodes_within_its_cap() {
    use crate::audit::cursor::{
        ChainEvidence, CursorEvidence, ForkPass, Segment, KEY_MAX, MAX_SEGMENTS,
    };
    let scope = "audit.0123456789abcdef";
    let far = || AuditPosition {
        at_ms: u64::MAX,
        chain: format!("node_{:016x}", u64::MAX),
        seq: u64::MAX,
        fork_hash: Some("f".repeat(64)),
        ..AuditPosition::default()
    };
    let worst = |chains: u64| AuditPosition {
        fleet_resume: Some(Box::new(far())),
        evidence: Some(Box::new(CursorEvidence {
            chains: (0..chains)
                .map(|i| ChainEvidence {
                    chain: format!("node_{i:016x}"),
                    segments: vec![
                        Segment {
                            head: [0xff; 16],
                            floor: u64::MAX,
                        };
                        MAX_SEGMENTS
                    ],
                    forks: u64::MAX,
                    digest: [0xff; 16],
                    pass: Some(ForkPass {
                        marker: Some((u64::MAX, "f".repeat(64))),
                        forks: u64::MAX,
                        digest: [0xff; 16],
                        overflow: true,
                    }),
                })
                .collect(),
        })),
        ..far()
    };
    let mut fitted = 0;
    for chains in [0, 1, 10, 50, 100, 150, 200, 1000, 2000] {
        let position = worst(chains);
        match position.mint(scope) {
            Some(key) => {
                assert!(key.len() <= KEY_MAX, "{chains} chains: {} bytes", key.len());
                assert_eq!(AuditPosition::parse_in(&key, scope), Some(position));
                fitted = chains;
            }
            None => assert!(chains > 0, "a cursor with nothing behind it always fits"),
        }
    }
    assert!(
        fitted >= 100,
        "the worst shape still fits a hundred chains ({fitted})"
    );
    assert_eq!(
        worst(2000).mint(scope),
        None,
        "past its cap, none is minted"
    );
    // A key longer than the cap is refused unread.
    let long = format!("v4:{}", "A".repeat(KEY_MAX));
    assert_eq!(AuditPosition::parse_in(&long, scope), None);
}

/// The gap bound ([`crate::audit::cursor::MAX_SEGMENTS`]), its defined behaviour: node_a holds
/// every odd seq 1..=19 (ten runs of its line, two past the eight a cursor names, so 1 and 3 ride
/// in the digest). Late, seq 2 fills a gap below the last named run and seq 18 one inside them.
/// Both are delivered, flagged late; the rows below the last named run repeat with them
/// (byte-identical), none is skipped, and the reader finishes. Both views.
#[test]
fn a_chain_with_more_gaps_than_a_cursor_names_repeats_never_skips() {
    let held: Vec<AuditEntry> = (1..=19u64)
        .step_by(2)
        .map(|seq| row("node_a", seq, seq * 1000, &format!("a.{seq}")))
        .collect();
    let mut rows = held.clone();
    rows.extend([
        row("node_a", 2, 2000, "a.2"),
        row("node_a", 18, 18_000, "a.18"),
    ]);
    for chain in [None, Some("node_a")] {
        let query = &AuditQuery {
            chain,
            limit: 10,
            ..Default::default()
        };
        let first = store_page(&held, query);
        assert_eq!(first.items.len(), 10);
        let pages = read_to_end(
            |after| store_page(&rows, &AuditQuery { after, ..*query }),
            first.last_position.clone(),
            10,
        );
        let served: Vec<&str> = pages.iter().flat_map(|page| actions(page)).collect();
        assert_eq!(
            served,
            ["a.1", "a.2", "a.3", "a.18"],
            "{chain:?}: every late row, with the rows below the last named run"
        );
        assert!(pages.iter().all(|page| page.late), "{chain:?}");
        let mut union = vec![first];
        union.extend(pages);
        assert_union_holds(&union, &rows);
    }
}
