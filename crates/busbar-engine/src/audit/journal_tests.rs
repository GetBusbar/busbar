// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn plane_store_stage_restores_on_cancellation_and_unwind() {
    use std::future::Future;
    let core = super::JournalCore::default();
    let outer = super::PlaneStage::enter(&core.plane_stage, 1);
    let mut pending = Box::pin(core.plane_store_io(std::future::pending::<()>()));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut cx).is_pending());
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 2);
    drop(pending);
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 1);
    drop(outer);
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 0);
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _outer = super::PlaneStage::enter(&core.plane_stage, 1);
        let _inner = super::PlaneStage::enter(&core.plane_stage, 2);
        panic!("test stage unwinding");
    }));
    assert!(failed.is_err());
    assert_eq!(core.plane_stage.load(super::Ordering::Acquire), 0);
}

#[test]
fn a_retried_row_that_loses_its_place_is_not_an_unresolved_write() {
    fn row(resource: &str) -> AdminRow<'_> {
        AdminRow {
            action: "key.create",
            resource,
            outcome: "applied",
            actor: "op",
            ..AdminRow::default()
        }
    }
    let (store, _held) = crate::journal::fixture::store("journal-superseded-retry");
    let ledger = Ledger::default();
    ledger
        .journal
        .attach_store(Arc::clone(&store))
        .expect("attach");
    let chain = ledger.journal.chain_name();
    let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}");
    let (ours, hash) = build_row(chain.clone(), 1, GENESIS, &row("key:ours"), 1000);
    let (peer, _) = build_row(chain.clone(), 1, GENESIS, &row("key:peer"), 1000);
    let peer = encode_stored_row(&peer).expect("enc peer");
    assert!(st::host_cas_batch_sync(
        &store,
        &[(
            AUDIT_STORE_INSTANCE,
            schema.as_str(),
            &1u64.to_be_bytes(),
            None,
            peer.as_slice(),
        )],
    )
    .expect("peer write"));
    lock(&ledger.journal.core.pending_writes).insert(
        10,
        PendingWrite {
            at_ms: 1000,
            prev_seq: 0,
            prev_hash: GENESIS.to_owned(),
            schema,
            key: 1u64.to_be_bytes(),
            bytes: encode_stored_row(&ours).expect("enc ours"),
            row: ours,
            hash,
            stable_retry: true,
        },
    );
    crate::journal::fixture::run(
        ledger
            .journal
            .core
            .append_serialized(&row("key:next"), None),
    )
    .expect("the next row is written");
    assert_eq!(*lock(&ledger.journal.core.unresolved_err), None);
}

#[test]
fn a_stale_peer_chain_is_dropped_however_few_are_cached() {
    let ledger = Ledger::default();
    let stale = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(61))
        .expect("clock");
    {
        let mut cached = lock(&ledger.journal.core.remote_chains);
        let old = RemoteCache {
            refreshed_at: stale,
            ..RemoteCache::from_rows(Rows::new(), String::new())
        };
        cached.insert("peer".to_owned(), old);
        let fresh = RemoteCache::from_rows(Rows::new(), String::new());
        cached.insert("live".to_owned(), fresh);
    }
    ledger.journal.core.prune_remote_caches();
    let cached = lock(&ledger.journal.core.remote_chains);
    assert_eq!(cached.keys().collect::<Vec<_>>(), ["live"]);
}

const CURSOR_KEY: [u8; 32] = [7; 32];

/// How often the store is read while a journal attaches to it, over `names` registered chains of the boot roster.
fn reads_to_attach(id: &str, names: u32) -> u64 {
    let (store, held) = crate::journal::fixture::store(id);
    let seed = |instance: &str, schema: &str, key: &[u8]| {
        let row = [(instance, schema, key, None, &b"1"[..])];
        assert_eq!(st::host_cas_batch_sync(&store, &row), Ok(true));
    };
    for n in 0..names {
        let name = format!("old-{n}");
        let claim = format!("claim:{name}");
        let schema = format!("{AUDIT_STORE_SCHEMA}.{name}");
        seed(BOOT_NODE_INSTANCE, BOOT_NODE_SCHEMA, claim.as_bytes());
        seed(AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, name.as_bytes());
        seed(AUDIT_STORE_INSTANCE, &schema, &1u64.to_be_bytes());
    }
    let reads = Arc::new(AtomicU64::new(0));
    let seen = Arc::clone(&reads);
    lock(&held).on_read = Some(Box::new(move || {
        seen.fetch_add(1, Ordering::Relaxed);
    }));
    let ledger = Ledger::default();
    ledger.journal.attach_store(store).expect("attach");
    reads.load(Ordering::Relaxed)
}

#[test]
fn an_attach_reads_nothing_for_the_chains_already_registered() {
    let none = reads_to_attach("journal-roster-empty", 0);
    assert_eq!(reads_to_attach("journal-roster-known", 20), none);
}

#[test]
fn a_key_write_that_lost_its_place_goes_before_the_next_plane_commit() {
    use std::time::{Duration, Instant};

    let (store, held) = crate::journal::fixture::store("journal-key-turn");
    let ledger = Ledger::default();
    let attached = ledger.journal.attach_store(Arc::clone(&store));
    attached.expect("attach");
    let row = |id: u64| -> super::super::PlaneRow {
        let [action, key, at] = ["tools/call", "vk_1", "mcp"].map(str::to_owned);
        let (tool, unit) = (format!("tool-{id}"), format!("unit-{id}"));
        ("applied", action, tool, key, unit, at, id)
    };
    // How long after a key write found its place taken the plane writer's next commit reaches the store.
    let waited = |rows: &[super::super::PlaneRow], singly: bool| -> Duration {
        let staged = ledger.prepare_audit_with("key.create", "key:1", "op", None);
        let staged = staged.expect("staged");
        let other = ledger.try_admin("plane.step", "first", "applied", "op");
        other.expect("another row takes the place");
        let lost = Instant::now();
        assert_eq!(staged.resync_if_present(&store), Ok(true));
        let first = Arc::new(Mutex::new(None::<Duration>));
        let seen = Arc::clone(&first);
        lock(&held).on_commit = Some(Box::new(move |_| {
            lock(&seen).get_or_insert_with(|| lost.elapsed());
            None
        }));
        let core = &ledger.journal.core;
        let wrote = crate::journal::fixture::run(async {
            if singly {
                core.append_rows_singly(rows, 0).await
            } else {
                core.append_plane_rows(rows).await
            }
        });
        lock(&held).on_commit = None;
        assert_eq!(wrote, (rows.len(), None));
        let first = *lock(&first);
        first.expect("the rows were committed")
    };
    let turn = Duration::from_millis(90);
    let batch = waited(&[row(1_001), row(1_002)], false);
    assert!(batch >= turn, "a batch went ahead after {batch:?}");
    let single = waited(&[row(1_003)], true);
    assert!(single >= turn, "a single row went ahead after {single:?}");
}

#[test]
fn a_stream_limit_of_zero_is_one() {
    let parsed = Ledger::default().validate_audit_stream_query("limit=0");
    assert_eq!(parsed, Ok((1, None)));
}

#[test]
fn a_stream_cursor_past_the_end_of_this_nodes_chain_has_expired() {
    let ledger = Ledger::default();
    ledger.set_cursor_keys(Some(&[CURSOR_KEY]));
    for resource in ["one", "two"] {
        let wrote = ledger.try_admin("key.create", resource, "applied", "op");
        assert_eq!(wrote, Ok(()));
    }
    let chain = ledger.journal.chain_name();
    let cursor = |seq| encode_stream_cursor(&CURSOR_KEY, &chain, seq).expect("a cursor");
    let open = |seq| {
        let resume = cursor(seq);
        crate::journal::fixture::run(ledger.audit_stream_open_async(None, Some(&resume)))
    };
    assert_eq!(open(2), Ok(2), "the newest row is held");
    let oldest = cursor(0);
    assert_eq!(open(5), Err(("cursor_expired", oldest)));
}

#[test]
fn an_audit_read_that_cannot_be_prepared_answers_as_any_failed_read() {
    let (store, _held) = crate::journal::fixture::store("journal-read-corrupt");
    let ledger = Ledger::default();
    let attached = ledger.journal.attach_store(Arc::clone(&store));
    attached.expect("attach");
    let schema = format!("{AUDIT_STORE_SCHEMA}.{}", ledger.journal.chain_name());
    let (key, value) = (1u64.to_be_bytes(), &b"not a row"[..]);
    let corrupt = [(AUDIT_STORE_INSTANCE, &schema[..], &key[..], None, value)];
    assert_eq!(st::host_cas_batch_sync(&store, &corrupt), Ok(true));
    ledger.journal.core.mark_dirty();
    let text = "audit journal read failed".to_owned();
    let failed = Err(("store_unavailable", text));
    assert_eq!(ledger.audit_checked(""), failed);
    let read = crate::journal::fixture::run(ledger.audit_checked_async(""));
    assert_eq!(read, failed);
}

#[test]
fn a_waiting_audit_read_takes_the_rows_of_one_moment_together() {
    use std::time::Duration;

    const NONE: &str = "order=asc&action=none";
    let (store, held) = crate::journal::fixture::store("journal-wait-pace");
    let ledger = Ledger::default();
    ledger.journal.attach_store(store).expect("attach");
    let scans = || lock(&held).first_page_scans;
    let idle = scans();
    let page = crate::journal::fixture::run(ledger.audit_checked_async(NONE));
    assert!(page.is_ok(), "{page:?}");
    let before = scans();
    let pass = (before - idle).max(1);
    crate::journal::fixture::run(async {
        // Rows of other actions keep landing while the read waits.
        let landing = async {
            loop {
                ledger.journal.core.notify.notify_waiters();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            () = landing => {}
            page = ledger.audit_wait(NONE, 5) => assert!(page.is_ok(), "{page:?}"),
            () = tokio::time::sleep(Duration::from_millis(150)) => {}
        }
    });
    let passes = (scans() - before) / pass;
    assert!(passes <= 10, "{passes} pages were built in 150 ms");
}

#[test]
fn a_page_of_this_nodes_own_chain_scans_nothing() {
    let (store, held) = crate::journal::fixture::store("journal-own-chain-page");
    let ledger = Ledger::default();
    ledger.journal.attach_store(store).expect("attach");
    ledger.set_cursor_keys(Some(&[CURSOR_KEY]));
    let wrote = ledger.try_admin("key.create", "key:1", "applied", "op");
    assert_eq!(wrote, Ok(()));
    let query = format!("chain={}", ledger.journal.chain_name());
    let before = lock(&held).first_page_scans;
    let page = crate::journal::fixture::run(ledger.audit_checked_async(&query));
    let page = page.expect("the rows are held");
    assert!(page.contains(r#""resource":"key:1""#), "{page}");
    let after = lock(&held).first_page_scans;
    assert_eq!(after, before);
}

#[test]
fn a_fleet_walk_passes_the_rows_written_after_a_clock_step_back() {
    let ledger = Ledger::default();
    ledger.set_cursor_keys(Some(&[CURSOR_KEY]));
    let chain = ledger.journal.chain_name();
    let spec = Ledger::admin_row("key.create", "key:1", "applied", "op");
    for seq in 1..=200u64 {
        let mut rows = ledger.journal.core.rows();
        let prev = rows.2.clone();
        // The clock went back one hour after row 100.
        let from = if seq > 100 { 1_000_000 } else { 4_600_000 };
        let (row, hash) = build_row(chain.clone(), seq, &prev, &spec, from + seq);
        push_row(&mut rows, row, hash);
    }
    let seq_of = |row: &json::Value| row.get("seq").and_then(json::Value::as_u64);
    let (mut query, mut served) = ("order=asc&limit=50".to_owned(), Vec::new());
    for _ in 0..8 {
        let page = ledger.audit_checked(&query);
        assert!(page.is_ok(), "{page:?}");
        let page = page.unwrap_or_default();
        let page = json::parse_value(page.as_bytes()).expect("a page");
        let items = page.get("items").and_then(json::Value::as_array);
        served.extend(items.expect("items").iter().filter_map(seq_of));
        if page.get("truncated").and_then(json::Value::as_bool) == Some(false) {
            break;
        }
        let next = json_str(&page, "next_cursor").expect("a cursor");
        query = format!("order=asc&limit=50&cursor={next}");
    }
    assert_eq!(served.len(), 200, "every row once: {served:?}");
    served.sort();
    assert_eq!(served, (1..=200).collect::<Vec<u64>>());
}
