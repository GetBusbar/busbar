// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 7: the `/audit` feed reads the ring by `seq`, strictly after a cursor.

use super::*;

fn append(log: &PlaneAuditLog, seq: u64, action: &str) {
    log.push_entry(
        AuditEntry {
            seq,
            ts: seq,
            action: action.into(),
            resource: "r".into(),
            outcome: "applied".into(),
            principal: "test".into(),
            prev_hash: String::new(),
            hash: seq.to_string(),
            scheme: crate::audit_ring::AUDIT_SCHEME_PIPE,
            recorded_here: false,
            ..Default::default()
        },
        "admin",
        Vec::new(),
        false,
    );
}

/// The position of the row `append` wrote at `seq`.
fn at(seq: u64) -> AuditPosition {
    AuditPosition {
        at_ms: seq * 1000,
        chain: "admin".into(),
        fork_hash: None,
        fleet_resume: None,
        evidence: None,
        seq,
    }
}

fn query<'a>(after: Option<u64>, descending: bool, actions: &'a [&'a str]) -> AuditQuery<'a> {
    AuditQuery {
        after: after.map(at),
        descending,
        limit: 100,
        actions,
        resource: None,
        ..Default::default()
    }
}

fn seqs(page: &crate::audit_ring::AuditPage) -> Vec<u64> {
    page.items.iter().map(|e| e.seq).collect()
}

#[test]
fn audit_action_filter_exact_and_noun() {
    let log = PlaneAuditLog::new();
    append(&log, 1, "hook.register");
    append(&log, 2, "hook.delete");
    append(&log, 3, "hooks.other");
    append(&log, 4, "key.mint");
    let exact = log
        .list_after(&query(None, false, &["hook.delete"]))
        .unwrap();
    assert_eq!(seqs(&exact), vec![2], "a dotted entry matches exactly");
    let noun = log.list_after(&query(None, false, &["hook"])).unwrap();
    assert_eq!(
        seqs(&noun),
        vec![1, 2],
        "a bare noun matches its family only"
    );
    let csv = log
        .list_after(&query(None, false, &["hook", "key.mint"]))
        .unwrap();
    assert_eq!(seqs(&csv), vec![1, 2, 4]);
}

#[test]
fn audit_keyset_resumes_strictly_after_and_never_skips() {
    let log = PlaneAuditLog::new();
    for seq in 1..=5 {
        append(&log, seq, "hook.register");
    }
    let asc = log.list_after(&query(Some(2), false, &[])).unwrap();
    assert_eq!(seqs(&asc), vec![3, 4, 5]);
    assert!(
        asc.complete,
        "an ascending read that reached the tail is caught up"
    );
    append(&log, 6, "hook.register");
    let more = log.list_after(&query(Some(5), false, &[])).unwrap();
    assert_eq!(
        seqs(&more),
        vec![6],
        "an append between pages is not skipped or repeated"
    );
    let desc = log.list_after(&query(Some(4), true, &[])).unwrap();
    assert_eq!(seqs(&desc), vec![3, 2, 1]);
    assert!(!desc.truncated, "a descending list terminates");
    assert_eq!(desc.semantics, "keyset");
}

#[test]
fn audit_cursor_below_the_ring_is_expired() {
    let log = PlaneAuditLog::new();
    for seq in 1..=(MAX_AUDIT_ENTRIES as u64 + 10) {
        append(&log, seq, "hook.register");
    }
    let oldest = 11;
    assert_eq!(
        log.list_after(&query(Some(3), false, &[])).err(),
        Some(at(oldest - 1)),
        "rows between the cursor and the ring were evicted"
    );
    assert!(log.list_after(&query(Some(oldest - 1), false, &[])).is_ok());
    assert!(
        log.list_after(&query(Some(3), true, &[])).is_ok(),
        "a descending list just ends"
    );
}

fn append_chain(log: &PlaneAuditLog, chain: &str, seq: u64, ts: u64, hash: &str) {
    log.push_entry(
        AuditEntry {
            chain: chain.into(),
            seq,
            ts,
            hash: hash.into(),
            ..Default::default()
        },
        chain,
        Vec::new(),
        false,
    );
}

#[test]
fn chain_scope_ignores_unrelated_evictions_and_remembers_a_tombstone() {
    let log = PlaneAuditLog::new();
    append_chain(&log, "admin", 1, 1, "first");
    append_chain(&log, "remote", 1, 1, "old");
    for seq in 2..=MAX_AUDIT_ENTRIES as u64 + 1 {
        append(&log, seq, "hook.register");
    }

    let mut scoped = query(Some(1), false, &[]);
    scoped.chain = Some("admin");
    assert_eq!(log.list_after(&scoped).unwrap().items[0].seq, 2);
    assert_eq!(
        log.list_after(&query(Some(1), false, &[]))
            .unwrap_err()
            .chain,
        "remote"
    );

    scoped.after = Some(at(0));
    scoped.chain = Some("never-seen");
    assert!(log.list_after(&scoped).unwrap().items.is_empty());
    scoped.chain = Some("remote");
    let restart = log.list_after(&scoped).unwrap_err();
    assert_eq!((restart.chain.as_str(), restart.seq), ("remote", 1));

    append_chain(&log, "remote", 2, u64::MAX, "new");
    assert_eq!(log.list_after(&scoped).unwrap_err(), restart);
    scoped.after = Some(restart);
    assert_eq!(log.list_after(&scoped).unwrap().items[0].seq, 2);
}

#[test]
fn chain_scope_keeps_fork_siblings_resumable() {
    let log = PlaneAuditLog::new();
    for hash in ["a", "b", "c"] {
        append_chain(&log, "admin", 1, 1, hash);
    }
    for seq in 2..=MAX_AUDIT_ENTRIES as u64 {
        append(&log, seq, "hook.register");
    }
    let mut scoped = query(Some(1), false, &[]);
    scoped.chain = Some("admin");
    scoped.after.as_mut().unwrap().fork_hash = Some("a".into());

    let restart = log.list_after(&scoped).unwrap_err();
    assert_eq!(restart.fork_hash.as_deref(), Some("b"));
    scoped.after = Some(restart);
    assert_eq!(log.list_after(&scoped).unwrap().items[0].hash, "c");
}

#[test]
fn forgotten_chain_falls_back_and_starts_tracking_again_when_reintroduced() {
    let log = PlaneAuditLog::new();
    let cap = MAX_AUDIT_ENTRIES as u64;
    append_chain(&log, "old", 7, 0, "forgotten");
    for seq in 1..=cap {
        append_chain(&log, &format!("ghost-{seq}"), 1, seq, "ghost");
    }
    for seq in 1..=cap {
        append_chain(&log, "admin", seq, cap + seq, "admin");
    }
    {
        let ring = log.ring.lock().unwrap();
        assert_eq!(ring.tombstones.len(), MAX_AUDIT_ENTRIES);
        assert_eq!(ring.chains.len(), MAX_AUDIT_ENTRIES + 1);
        assert!(!ring.chains.contains_key("old"));
    }

    let mut scoped = query(Some(0), false, &[]);
    scoped.chain = Some("old");
    let fleet_restart = log.list_after(&query(Some(0), false, &[])).unwrap_err();
    let restart = log.list_after(&scoped).unwrap_err();
    assert_eq!(restart.fleet_resume.as_deref(), Some(&fleet_restart));
    scoped.after = Some(AuditPosition::parse(&restart.key()).unwrap());
    assert!(log.list_after(&scoped).unwrap().items.is_empty());

    // The late record is immediately evicted, but its scoped position is known.
    append_chain(&log, "old", 8, 0, "tracked-again");
    let after = scoped.after.as_mut().unwrap();
    after.at_ms = u64::MAX;
    after.seq = 7;
    assert_eq!(log.list_after(&scoped).unwrap_err().seq, 8);
    let previous = log.list_after(&scoped).unwrap_err();
    append_chain(&log, "old", 9, u64::MAX, "live-first");
    append_chain(&log, "old", 10, u64::MAX, "live-rest");
    scoped.after = Some(AuditPosition::parse(&previous.key()).unwrap());
    let restart = log.list_after(&scoped).unwrap_err();
    assert_eq!(restart.seq, 8);
    let latest_fleet_restart = log.list_after(&query(Some(0), false, &[])).unwrap_err();
    assert_eq!(restart.fleet_resume.as_deref(), Some(&latest_fleet_restart));

    let parsed = AuditPosition::parse(&restart.key()).unwrap();
    let fleet_restart = log
        .list_after(&AuditQuery {
            after: Some(parsed.clone()),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(fleet_restart, latest_fleet_restart);

    scoped.after = Some(parsed);
    scoped.limit = 1;
    let page = log.list_after(&scoped).unwrap();
    assert_eq!(seqs(&page), vec![9]);
    scoped.after = page.last_position;
    let next = log.list_after(&scoped).unwrap();
    assert_eq!(seqs(&next), vec![10]);
    scoped.after = next.last_position;
    assert!(log.list_after(&scoped).unwrap().items.is_empty());
}

#[test]
fn ordinary_cursor_chain_text_cannot_become_compound_provenance() {
    let mut ordinary = at(3);
    ordinary.chain = "v3:aa:bb.~fleet-00".into();
    for fork_hash in [None, Some("fork".to_owned())] {
        ordinary.fork_hash = fork_hash;
        let parsed = AuditPosition::parse(&ordinary.key()).unwrap();
        // Minted v4 (one cursor format), it comes back saying nothing is behind it.
        assert_eq!(
            parsed,
            AuditPosition {
                evidence: Some(Box::default()),
                ..ordinary.clone()
            }
        );
        assert!(parsed.fleet_resume.is_none());
    }
}

#[tokio::test]
async fn audit_wait_wakes_on_mutation() {
    let log = std::sync::Arc::new(PlaneAuditLog::new());
    let waiter = log.clone();
    let woke = tokio::spawn(async move {
        let notified = waiter.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        tokio::time::timeout(std::time::Duration::from_secs(5), notified)
            .await
            .is_ok()
    });
    tokio::task::yield_now().await;
    append(&log, 1, "hook.register");
    assert!(woke.await.unwrap(), "an append pulses the waiting feed");
}
