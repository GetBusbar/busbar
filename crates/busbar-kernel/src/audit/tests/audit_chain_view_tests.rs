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
        cursor.clone_from(&page.last_position);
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
        cursor.clone_from(&page.last_position);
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

/// A v1 key round-trips its evidence exactly, a position without evidence is minted saying nothing
/// is behind it (keys of an untagged (pre-release) form are refused: Designer 2 CHANGE 13:28), and an edited v1 key is
/// refused, never interpreted.
#[test]
fn a_v1_cursor_round_trips_and_an_edited_one_is_refused() {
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
        ended: crate::audit::cursor::EndedEvidence {
            rows: 1500,
            digest: [3; 16],
            pass: Some(crate::audit::cursor::EndedPass {
                marker: Some(("node_c".into(), 2, "c2".into())),
                rows: 7,
                digest: [5; 16],
            }),
        },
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
    assert!(key.starts_with("v1:"), "{key}");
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
    assert_eq!(AuditPosition::parse("v1:"), None);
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

/// The ruling's keyed check: a v1 key edited and re-sealed with the public digest (anyone can
/// compute a SHA-256) is refused; only the node's key seals a cursor it accepts.
#[test]
fn a_v1_key_resealed_after_an_edit_is_refused() {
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
        .strip_prefix("v1:")
        .expect("an ascending page mints a v1 key");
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
    let forged = format!("v1:{}", engine.encode(&bytes));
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
fn a_v1_key_is_bound_to_its_scope_and_survives_a_key_rotation() {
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
    crate::audit::cursor::install_key(Some(&material[..]));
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
    // Minted, a restart position says nothing is behind it (one cursor format, v1).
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
                // Every cursor is minted v1: one without evidence (a descending page's) comes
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
        // A key of an untagged (pre-release) form is refused (Designer 2 CHANGE 13:28: one cursor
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
/// before v1 (a bare position, one with a fork hash, a scoped restart) carries no tag, so it is
/// refused under every scope, never accepted unauthenticated; and every position the server hands
/// out (a mid-page row position, a restart position) is minted as a tagged v1 key that it accepts.
#[test]
fn a_cursor_of_an_untagged_form_is_refused_and_every_minted_cursor_is_v1() {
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
    // A stream's mid-batch event id: the chain view's position after its first row.
    let stream = log
        .list_after(&AuditQuery {
            chain: Some("node_a"),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(stream.positions.len(), 2);
    let computed = crate::audit::cursor::CursorEvidence {
        chains: vec![crate::audit::cursor::ChainEvidence {
            chain: "node_a".into(),
            segments: vec![crate::audit::cursor::Segment {
                head: crate::audit::cursor::row_tag("m"),
                floor: 1,
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    for (what, position, evidence) in [
        (
            "a mid-page row position",
            &page.positions[0],
            crate::audit::cursor::CursorEvidence::default(),
        ),
        (
            "a restart position",
            &restart,
            crate::audit::cursor::CursorEvidence::default(),
        ),
        (
            "a mid-batch stream event id",
            &stream.positions[0],
            computed,
        ),
    ] {
        let key = position.key_in(scope);
        assert!(key.starts_with("v1:"), "{what} is minted as v1: {key}");
        let parsed = AuditPosition::parse_in(&key, scope)
            .unwrap_or_else(|| panic!("{what}: the server accepts the cursor it minted"));
        assert_eq!(
            parsed.evidence.as_deref(),
            Some(&evidence),
            "{what} carries exactly the evidence of the rows behind it"
        );
    }
    // The restart claims no row behind it: every retained row is past it, so none is skipped.
    assert!(placed
        .iter()
        .all(|row| row.cmp_position(&restart) == std::cmp::Ordering::Greater));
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
    let mut refused = None;
    for _ in 0..20 {
        let page = store_page(
            &rows,
            &AuditQuery {
                after: after.clone(),
                ..all
            },
        );
        assert!(
            !page.items.is_empty(),
            "2,000 live chains with forks do not fit one cursor: the walk is refused before its end"
        );
        let at = page.last_position.clone().expect("a page names its cursor");
        let Some(key) = minted(&at, scope) else {
            refused = Some(at);
            break;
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
    // Never minted past its cap: refused only where the live chains behind the position carry more
    // evidence than one cursor holds (the bound docs/admin-api.md states).
    let at = refused
        .expect("2,000 live chains with forks are refused one cursor, never minted past its cap");
    let named = at
        .evidence
        .as_deref()
        .map_or(0, |evidence| evidence.chains.len());
    assert!(
        named > 100,
        "a cursor is refused only past the live-chain bound ({named} chains behind it)"
    );
}

/// Designer 2 CHANGE (13:28) point 3, the worst case: evidence of the largest shape a cursor can
/// carry (every chain with the most runs, the largest counts and floors, a re-read in progress with
/// a marker, overflowed) under the longest position (a fork hash and a fleet restart), over ever
/// more chains. The key minted is always within its cap, or none is minted at all; a key minted
/// reads back exactly.
#[test]
fn the_worst_case_cursor_encodes_within_its_cap() {
    use crate::audit::cursor::{
        ChainEvidence, CursorEvidence, EndedEvidence, EndedPass, ForkPass, Segment, KEY_MAX,
        MAX_SEGMENTS,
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
            ended: EndedEvidence {
                rows: u64::MAX,
                digest: [0xff; 16],
                pass: Some(EndedPass {
                    marker: Some((format!("node_{:016x}", u64::MAX), u64::MAX, "f".repeat(64))),
                    rows: u64::MAX,
                    digest: [0xff; 16],
                }),
            },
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
        fitted >= 10,
        "the worst shape still fits ten chains ({fitted}) under the listener's header cap"
    );
    assert_eq!(
        worst(2000).mint(scope),
        None,
        "past its cap, none is minted"
    );
    // A key longer than the cap is refused unread.
    let long = format!("v1:{}", "A".repeat(KEY_MAX));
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

/// Designer 2A 14:22 B1 (13:28 point 6): on a node without a Store, every audit append takes the
/// ring lock, so a read clones the ring under it and computes its page (the evidence: hash maps,
/// SHA-256 per row, per event in one chain's view) outside it. The probe runs at the start of every
/// page computation and finds the ring lock free.
#[test]
fn a_ring_read_computes_its_page_outside_the_ring_lock() {
    let log = std::sync::Arc::new(line_log());
    let probed = std::rc::Rc::new(std::cell::Cell::new((0u32, 0u32)));
    {
        let (log, probed) = (log.clone(), probed.clone());
        PAGE_PROBE.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                let held = log.ring.try_lock().is_err();
                let (pages, locked) = probed.get();
                probed.set((pages + 1, locked + u32::from(held)));
            }));
        });
    }
    for chain in [None, Some("node_a")] {
        log.list_after(&AuditQuery {
            chain,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    }
    PAGE_PROBE.with(|probe| *probe.borrow_mut() = None);
    let (pages, locked) = probed.get();
    assert_eq!(pages, 2, "both reads computed a page");
    assert_eq!(
        locked, 0,
        "no page is computed while holding the ring lock every append takes"
    );
}

/// Designer 2A 14:22 B2 (13:28 point 4): a cursor minted on one node verifies on every node of the
/// deployment, or the fleet read is refused. Two simulated nodes: without a signing key each holds
/// its own key, so node B cannot verify node A's cursor: with one node serving that is its own walk,
/// with two the read is refused (published code and remedy) rather than handing out cursors another
/// node rejects for ever. With the same signing key on both, B verifies A's cursor.
#[test]
fn a_cursor_minted_on_one_node_verifies_on_every_node_or_the_fleet_read_is_refused() {
    use crate::audit::cursor::{CursorEvidence, CursorKeys};
    let scope = "audit.0123456789abcdef";
    let none = CursorEvidence::default();

    let (a, b) = (CursorKeys::new(), CursorKeys::new());
    let minted = a
        .encode("base", &none, scope)
        .expect("a cursor with nothing behind it fits");
    assert_eq!(
        b.decode(&minted, scope),
        None,
        "node B cannot verify a cursor node A minted under its own key"
    );
    assert!(
        a.serves_fleet(1),
        "one node serving: its own key serves its walk"
    );
    assert!(
        !a.serves_fleet(2),
        "two nodes without a shared key: refused, never a cursor the other node rejects"
    );

    let material = [7u8; 32];
    let (mut a, mut b) = (CursorKeys::new(), CursorKeys::new());
    a.install(Some(&material[..]));
    b.install(Some(&material[..]));
    let minted = a.encode("base", &none, scope).unwrap();
    assert_eq!(
        b.decode(&minted, scope),
        Some(("base".to_owned(), none.clone())),
        "the same signing key on both nodes: B verifies A's cursor"
    );
    assert!(a.serves_fleet(2) && b.serves_fleet(5));
}

/// Designer 2A 14:22 B2: `set_signing_keys(None)` drops the signing key's cursor key: a cursor
/// minted under it is refused, and the node no longer claims a key it shares with others.
#[test]
fn removing_the_signing_key_drops_its_cursor_key() {
    use crate::audit::cursor::{CursorEvidence, CursorKeys};
    let scope = "audit.0123456789abcdef";
    let none = CursorEvidence::default();
    let mut keys = CursorKeys::new();
    keys.install(Some(&[9u8; 32][..]));
    let minted = keys.encode("base", &none, scope).unwrap();
    assert!(keys.serves_fleet(2));
    keys.install(None);
    assert_eq!(
        keys.decode(&minted, scope),
        None,
        "a cursor minted under the removed signing key is refused"
    );
    assert!(!keys.serves_fleet(2), "no shared key is held any more");
    let own = keys.encode("base", &none, scope).unwrap();
    assert!(
        keys.decode(&own, scope).is_some(),
        "the node still mints and reads its own walk"
    );
}

/// `store_page` over a fleet where the chains `ended` names ended.
fn store_page_ended(
    rows: &[AuditEntry],
    query: &AuditQuery<'_>,
    ended: &EndedChains,
) -> crate::audit_ring::AuditPage {
    let mut rows = rows.to_vec();
    rows.sort_by(|a, b| (&a.chain, a.seq, &a.hash).cmp(&(&b.chain, b.seq, &b.hash)));
    page_of_ended(place(&rows), query, ended)
}

/// Walks the fleet view from `after` to its end over `rows`, every cursor minted under `scope` and
/// read back the way a client sends it (never an early return: a cursor that is not minted fails).
fn walk_minted(
    rows: &[AuditEntry],
    ended: &EndedChains,
    after: Option<AuditPosition>,
    scope: &str,
) -> (Vec<crate::audit_ring::AuditPage>, Option<AuditPosition>) {
    let mut after = after;
    let mut pages = Vec::new();
    loop {
        assert!(pages.len() < 50, "the walk did not finish");
        let page = store_page_ended(
            rows,
            &AuditQuery {
                after: after.clone(),
                limit: 1000,
                ..Default::default()
            },
            ended,
        );
        if page.items.is_empty() {
            return (pages, after);
        }
        let at = page.last_position.clone().expect("a page names its cursor");
        let key = at.mint(scope).unwrap_or_else(|| {
            panic!(
                "page {}: a fleet cursor was refused ({} chains named)",
                pages.len(),
                at.evidence.as_deref().map_or(0, |e| e.chains.len())
            )
        });
        assert!(key.len() <= crate::audit::cursor::KEY_MAX);
        after = Some(AuditPosition::parse_in(&key, scope).expect("the server reads what it mints"));
        pages.push(page);
    }
}

/// 1,500 ended chains (boots one after another, each with a gap in its line) and 10 live ones
/// writing across the whole span.
fn ended_fleet() -> (Vec<AuditEntry>, EndedChains) {
    let mut rows = Vec::new();
    let mut ended = EndedChains::new();
    for i in 0..1500u64 {
        let chain = format!("node_{i:016x}");
        rows.extend([
            row(&chain, 1, 10 * i + 1, "ended.1"),
            row(&chain, 3, 10 * i + 2, "ended.3"),
        ]);
        ended.insert(chain);
    }
    for j in 0..10u64 {
        let chain = format!("live_{j:02}");
        for k in 0..50u64 {
            rows.push(row(&chain, k + 1, 300 * k + j, "live"));
        }
    }
    (rows, ended)
}

/// Designer 2A 14:20 ruling (b), 14:22 B3: the fleet cursor names only chains that can still produce
/// rows. A chain that ended (its node identity retired from the roster) and has been read to its end
/// drops out of the cursor, so a fleet of 1,500 ended chains plus 10 live ones mints a cursor on
/// every page (no 409), every row is served exactly once, and the last cursor names only live chains.
#[test]
fn ended_chains_read_to_their_end_leave_the_fleet_cursor() {
    let scope = "audit.0123456789abcdef";
    let (rows, ended) = ended_fleet();
    let (pages, last) = walk_minted(&rows, &ended, None, scope);
    assert_union_holds(&pages, &rows);
    let served: usize = pages.iter().map(|page| page.items.len()).sum();
    assert_eq!(served, rows.len(), "every row once, none repeated");
    assert!(pages.iter().all(|page| !page.late));
    let evidence = last.and_then(|at| at.evidence).expect("the last cursor");
    assert!(
        evidence
            .chains
            .iter()
            .all(|chain| !ended.contains(&chain.chain)),
        "the last cursor names live chains only: {:?}",
        evidence.chains.iter().map(|c| &c.chain).collect::<Vec<_>>()
    );
}

/// Designer 2A 14:20 ruling (b): an ended chain that left the cursor is still covered by it. A
/// row that arrives on it later (a fork restored from a backup) and a whole ended chain whose rows
/// arrive behind the cursor (a node that stopped right after its last commit) are both served,
/// flagged late; rows repeat (byte-identical), none is skipped, and the reader finishes.
#[test]
fn a_late_row_on_an_ended_chain_or_a_late_ended_chain_is_served() {
    let scope = "audit.0123456789abcdef";
    let (mut rows, mut ended) = ended_fleet();
    let (_, cursor) = walk_minted(&rows, &ended, None, scope);
    let mut fork = row("node_0000000000000003", 1, 31, "late.fork");
    fork.hash = "restored".into();
    let late_chain = "node_late";
    let late = vec![
        fork,
        row(late_chain, 1, 5, "late.chain.1"),
        row(late_chain, 2, 6, "late.chain.2"),
    ];
    rows.extend(late.iter().cloned());
    ended.insert(late_chain.to_owned());
    let (pages, cursor) = walk_minted(&rows, &ended, cursor, scope);
    assert_union_holds(&pages, &late);
    assert!(pages.iter().any(|page| page.late), "flagged late");
    let (again, _) = walk_minted(&rows, &ended, cursor, scope);
    assert!(
        again.is_empty(),
        "read to its end, the cursor serves nothing more"
    );
}

/// Designer 2A 14:22 B4: a stream reconnecting with the `Last-Event-ID` of an event in the middle of
/// a batch resumes exactly after that event (nothing repeated, nothing missed), because the id
/// carries the evidence computed at its row: a fork of an earlier row arriving in between is served
/// once, flagged late, and the rows the reader already had are not served again.
#[test]
fn a_mid_batch_last_event_id_resumes_exactly_after_its_event() {
    let scope = "audit-stream.node_a";
    let log = PlaneAuditLog::new();
    for seq in 1..=6u64 {
        push(&log, row("node_a", seq, seq * 1000, &format!("a.{seq}")));
    }
    let chain = AuditQuery {
        chain: Some("node_a"),
        limit: 10,
        ..Default::default()
    };
    let batch = log.list_after(&chain).unwrap();
    assert_eq!(actions(&batch), ["a.1", "a.2", "a.3", "a.4", "a.5", "a.6"]);
    let id = batch.positions[2].key_in(scope);
    let at = AuditPosition::parse_in(&id, scope).expect("a mid-batch id is a full cursor");
    let evidence = at.evidence.as_deref().expect("evidence");
    assert_eq!(
        evidence.chains[0].segments[0].head,
        crate::audit::cursor::row_tag("node_a-3"),
        "the id's evidence is computed at its own row"
    );
    let resumed = log
        .list_after(&AuditQuery {
            after: Some(at.clone()),
            ..chain
        })
        .unwrap();
    assert_eq!(
        actions(&resumed),
        ["a.4", "a.5", "a.6"],
        "nothing repeated, nothing missed"
    );
    assert!(!resumed.late);

    let mut fork = row("node_a", 2, 2500, "a.2.fork");
    fork.hash = "node_a-2-fork".into();
    push(&log, fork);
    let resumed = log
        .list_after(&AuditQuery {
            after: Some(at),
            ..chain
        })
        .unwrap();
    assert_eq!(
        actions(&resumed),
        ["a.2.fork", "a.4", "a.5", "a.6"],
        "the late fork once, then the rows after the event"
    );
    assert_eq!(resumed.late_rows, "1");
}

static REFUSAL_ROWS: std::sync::Mutex<Vec<(String, String, String, String)>> =
    std::sync::Mutex::new(Vec::new());

fn capture_refusal(action: &str, resource: &str, outcome: &'static str, principal: &str) {
    REFUSAL_ROWS.lock().unwrap().push((
        action.to_owned(),
        resource.to_owned(),
        outcome.to_owned(),
        principal.to_owned(),
    ));
}

/// Designer 2A point 2: a cursor whose tag fails is told from one that is merely malformed, and a
/// cursor minted under the right key is neither.
#[test]
fn only_a_cursor_whose_tag_fails_is_a_bad_signature() {
    use crate::audit::cursor::{bad_signature, encode, install_key, CursorEvidence};
    let scope = "audit.0123456789abcdef";
    install_key(Some(&[3u8; 32][..]));
    let good = encode("base", &CursorEvidence::default(), scope).unwrap();
    assert!(!bad_signature(&good, scope), "a cursor this node minted");
    assert!(
        bad_signature(&good, "audit.fedcba9876543210"),
        "the tag covers the reader scope"
    );
    let mut edited = good.clone().into_bytes();
    let mid = edited.len() / 2;
    edited[mid] = if edited[mid] == b'A' { b'B' } else { b'A' };
    assert!(
        bad_signature(std::str::from_utf8(&edited).unwrap(), scope),
        "an edited cursor"
    );
    install_key(None);
    install_key(Some(&[4u8; 32][..]));
    assert!(
        bad_signature(&good, scope),
        "a cursor minted under a key this node does not hold"
    );
    assert!(!bad_signature("not base64 !!", scope), "malformed");
    assert!(!bad_signature("AAAA", scope), "too short to carry a tag");
}

/// Designer 2A point 2: N bad cursors from one principal in a window are N in the counter and ONE
/// audit row, whose subject is the presenting principal; the row names no cursor bytes.
#[test]
fn n_bad_cursors_in_a_window_are_one_row_and_a_count_of_n() {
    use crate::audit::cursor::{refuse_into, BAD_SIGNATURE, REFUSED_ACTION};
    let gate = std::sync::Mutex::new(crate::auth::login_limits::node::AuditGate::default());
    let counters = Counters::default();
    metrics::with_local_recorder(&counters, || {
        for second in 0..7u64 {
            refuse_into(&gate, capture_refusal, "key:n-bad", 1_000_000 + second);
        }
    });
    assert_eq!(
        counters.series("busbar_audit_cursor_refused_total"),
        [(
            format!("busbar_audit_cursor_refused_total{{reason={BAD_SIGNATURE}}}"),
            7
        )]
    );
    let rows: Vec<_> = REFUSAL_ROWS
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.3 == "key:n-bad")
        .cloned()
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "one row for seven refusals in a window: {rows:?}"
    );
    assert_eq!(rows[0].0, REFUSED_ACTION);
    assert_eq!(rows[0].2, "rejected");
    assert_eq!(
        rows[0].3, "key:n-bad",
        "the subject is the presenting principal"
    );
}

/// Another principal in the same window is its own row (the latch is per subject).
#[test]
fn a_second_principal_is_its_own_refusal_row() {
    use crate::audit::cursor::refuse_into;
    let gate = std::sync::Mutex::new(crate::auth::login_limits::node::AuditGate::default());
    refuse_into(&gate, capture_refusal, "key:p1", 2_000_000);
    refuse_into(&gate, capture_refusal, "key:p2", 2_000_001);
    refuse_into(&gate, capture_refusal, "key:p1", 2_000_002);
    let who: Vec<String> = REFUSAL_ROWS
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.3.clone())
        .filter(|p| p == "key:p1" || p == "key:p2")
        .collect();
    assert_eq!(who, ["key:p1", "key:p2"]);
}

/// Designer 2A 15:10 row 4: where more than one node serves and no cursor key is shared, no cursor is
/// minted, a `410`'s restart cursor included: the unshared refusal is judged before rows purged
/// behind the cursor answer a restart.
#[test]
fn an_unshared_cursor_key_is_refused_before_a_restart_cursor_is_minted() {
    let rows = vec![row("node_a", 3, 3000, "a.3"), row("node_a", 4, 4000, "a.4")];
    let query = AuditQuery {
        after: Some(AuditPosition {
            at_ms: 1000,
            chain: "node_a".into(),
            seq: 1,
            ..Default::default()
        }),
        limit: 10,
        chain: Some("node_a"),
        ..Default::default()
    };
    let shared = read_page(place(&rows), &query, &EndedChains::new(), true);
    assert!(
        matches!(shared, Err(AuditReadError::Expired(_))),
        "a shared key: seq 2 was purged behind the cursor, the read restarts: {shared:?}"
    );
    let unshared = read_page(place(&rows), &query, &EndedChains::new(), false);
    assert!(
        matches!(unshared, Err(AuditReadError::Unshared)),
        "no shared key: refused before a restart cursor is minted: {unshared:?}"
    );
}

/// Designer 2A 15:10 row 5: the roster is scanned once per lease interval, not on every Store-path
/// read or stream wake (the scan holds the records gate boot identity shares); a failed scan is not
/// held.
#[tokio::test]
async fn one_roster_scan_answers_the_audit_reads_of_one_lease_interval() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let cache = RosterCache::new();
    let scans = &AtomicUsize::new(0);
    let fails = &std::sync::atomic::AtomicBool::new(false);
    let fetch = move || async move {
        scans.fetch_add(1, SeqCst);
        if fails.load(SeqCst) {
            return Err(AuditReadError::Unavailable);
        }
        Ok::<(EndedChains, usize), AuditReadError>((EndedChains::from(["node_x".to_owned()]), 2))
    };
    let start = std::time::Instant::now();
    let at = |ms: u64| start + std::time::Duration::from_millis(ms);
    for ms in [
        0,
        1,
        4_000,
        crate::persistence::boot_identity::LEASE_TTL_MS - 1,
    ] {
        let (ended, serving) = cache.get(at(ms), fetch).await.expect("a roster");
        assert!(ended.contains("node_x") && serving == 2);
    }
    assert_eq!(
        scans.load(SeqCst),
        1,
        "one scan answers every read of one lease interval"
    );
    let ttl = crate::persistence::boot_identity::LEASE_TTL_MS;
    cache.get(at(ttl), fetch).await.expect("a roster");
    assert_eq!(scans.load(SeqCst), 2, "a stale roster is scanned again");
    fails.store(true, SeqCst);
    assert!(cache.get(at(3 * ttl), fetch).await.is_err());
    fails.store(false, SeqCst);
    cache.get(at(3 * ttl + 1), fetch).await.expect("a roster");
    assert_eq!(scans.load(SeqCst), 4, "a failed scan is not held");
}

/// Designer 2A 15:10 row 6: rows of an ended chain a reader was handed, deleted between its pages,
/// are told to the reader as missing (`missing: true`, on the page that finds it, once), not as rows
/// that arrived; the ended chains still held are re-read and the reader finishes.
#[test]
fn rows_gone_from_an_ended_chain_behind_the_cursor_are_reported_missing() {
    let scope = "audit.0123456789abcdef";
    let (mut rows, ended) = ended_fleet();
    let (pages, cursor) = walk_minted(&rows, &ended, None, scope);
    assert!(
        pages.iter().all(|page| !page.missing),
        "nothing went missing"
    );
    rows.retain(|entry| entry.chain != "node_0000000000000003");
    let (pages, cursor) = walk_minted(&rows, &ended, cursor, scope);
    let first = pages
        .first()
        .expect("the ended chains still held are re-read");
    assert!(
        first.missing,
        "the page says rows the reader was handed are gone"
    );
    assert!(pages[1..].iter().all(|page| !page.missing), "told once");
    let (again, _) = walk_minted(&rows, &ended, cursor, scope);
    assert!(again.is_empty(), "the reader finishes");
}

/// Security doctor 15:10: the refusals the gate held back are owed, never dropped: the shutdown
/// write (a reading past every window, as the refresher's last pass makes it) writes their count as
/// one row, once.
#[test]
fn the_held_back_refusals_are_written_at_shutdown() {
    use crate::audit::cursor::{refuse_into, write_owed_into, REFUSED_ACTION};
    let gate = std::sync::Mutex::new(crate::auth::login_limits::node::AuditGate::default());
    for second in 0..5u64 {
        refuse_into(&gate, capture_refusal, "key:owed", 3_000_000 + second);
    }
    write_owed_into(&gate, capture_refusal, u64::MAX);
    write_owed_into(&gate, capture_refusal, u64::MAX);
    let owed: Vec<_> = REFUSAL_ROWS
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.1 == "suppressed:4")
        .cloned()
        .collect();
    assert_eq!(
        owed,
        [(
            REFUSED_ACTION.to_string(),
            "suppressed:4".to_string(),
            "rejected".to_string(),
            "audit-cursor".to_string()
        )],
        "four held-back refusals are one owed row, written once"
    );
}

/// FORMATS (VERSIONS-ARE-155-PLUS-ONE): the audit cursor is born in 1.6.0 (1.5.5's admin cursor
/// was `k1`), so every key this build mints is version 1: `v1:` and base64url of a body whose
/// first byte is 1.
#[test]
fn every_minted_audit_cursor_is_version_one() {
    let key = AuditPosition::walk_start().key();
    let body = key.strip_prefix("v1:");
    assert!(body.is_some(), "minted as v1: {key}");
    let bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        body.unwrap_or_default(),
    )
    .unwrap_or_default();
    assert_eq!(bytes.first(), Some(&1), "the body is version 1");
    assert!(AuditPosition::parse(&key).is_some(), "it reads back");
}

/// LIM-FORK_BOUND: a chain with exactly 32 off-line rows behind a cursor is re-read without the
/// overflow flag; with 33 its re-read serves the chain complete, flagged `overflow`.
#[test]
fn fork_bound_admits_n_and_refuses_n_plus_one() {
    assert_eq!(crate::audit::cursor::FORK_BOUND, 32);
    for (forks, overflows) in [(32usize, false), (33, true)] {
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
        let late: Vec<AuditEntry> = (0..forks)
            .map(|i| fork_of_seq_1(&format!("f{i:04}"), 500, "a.fork"))
            .collect();
        for fork in &late {
            log.push_entry(fork.clone(), "node_a", Vec::new(), true);
        }
        for (query, cursor) in [(&all, fleet_cursor), (&scoped, chain_cursor)] {
            let pages = read_to_end(
                |after| log.list_after(&AuditQuery { after, ..*query }).unwrap(),
                cursor,
                50,
            );
            assert_union_holds(&pages, &late);
            assert!(
                pages.iter().all(|page| page.late),
                "{forks} forks: every page is late"
            );
            assert_eq!(
                pages.iter().any(|page| page.overflow),
                overflows,
                "{forks} off-line rows: overflow is {overflows}"
            );
        }
    }
}
