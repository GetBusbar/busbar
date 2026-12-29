// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn plane_drain_snapshot_distinguishes_intake_queue_and_blocked_store() {
    let (store, held) = crate::journal::fixture::store("plane-stage-observation");
    let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
    ledger.attach_journal_store(store).expect("attach");
    ledger.notary_live.store(true, Ordering::Release);
    ledger.seal(Unit {
        instance: "plane-tools".into(),
        status: 200,
        arrived_ms: now_ms(),
        plane_audits: vec![
            (
                busbar_plugin_sdk::plane::AUDIT_APPLIED,
                "tool.call".into(),
                "first".into(),
            ),
            (
                busbar_plugin_sdk::plane::AUDIT_APPLIED,
                "tool.call".into(),
                "second".into(),
            ),
        ],
        ..Unit::default()
    });
    let intake = ledger.audit_drain();
    assert!(intake.contains(r#""plane_intake":2,"plane_queued":0,"plane_in_flight":0,"plane_active_drains":0,"plane_writer_active":0,"plane_store_active":0"#), "{intake}");
    assert_eq!(
        ledger.audit_drain(),
        intake,
        "observation must not flush intake"
    );
    ledger.flush_intake();
    let queued = ledger.audit_drain();
    assert!(queued.contains(r#""plane_intake":0,"plane_queued":2,"plane_in_flight":0,"plane_active_drains":0,"plane_writer_active":0,"plane_store_active":0"#), "{queued}");
    let (arrived, go) = lock(&held).hold();
    let worker = Arc::clone(&ledger);
    let thread = std::thread::spawn(move || crate::journal::fixture::run(worker.drain_intake()));
    arrived
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("blocked store");
    let writing = ledger.audit_drain();
    // Release before assertions so a failed regression cannot strand the writer thread.
    go.send(()).expect("release store");
    thread.join().expect("drainer");
    assert!(writing.contains(r#""plane_intake":0,"plane_queued":0,"plane_in_flight":2,"plane_active_drains":1,"plane_writer_active":1,"plane_store_active":1"#), "{writing}");
    assert!(writing.contains(r#""plane_committed":0,"#), "{writing}");
    let done = ledger.audit_drain();
    assert!(done.contains(r#""plane_intake":0,"plane_queued":0,"plane_in_flight":0,"plane_active_drains":0,"plane_writer_active":0,"plane_store_active":0"#), "{done}");
    assert!(done.contains(r#""plane_committed":2,"#), "{done}");
}

#[test]
fn plane_drain_step_yields_between_intake_blocks() {
    let (store, _held) = crate::journal::fixture::store("plane-bounded-intake");
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.attach_journal_store(store).expect("attach");
    ledger.notary_live.store(true, Ordering::Release);
    let total = 2 * INTAKE_BLOCK_CAP + 24;
    for i in 0..total as u64 {
        ledger.seal(Unit {
            instance: "plane-mcp".into(),
            status: 200,
            request_id: i + 1,
            arrived_ms: now_ms(),
            plane_audits: vec![(
                busbar_plugin_sdk::plane::AUDIT_APPLIED,
                "tools/call".into(),
                format!("tool-{i}"),
            )],
            ..Unit::default()
        });
    }
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (true, INTAKE_BLOCK_CAP)
    );
    assert_eq!(
        ledger.intake_len.load(Ordering::Acquire),
        total - INTAKE_BLOCK_CAP,
        "a plane drain turn must persist a block before sealing the entire backlog"
    );
    assert_eq!(
        ledger.plane_audit.2.load(Ordering::Acquire),
        total - INTAKE_BLOCK_CAP
    );
    // A later arrival stays behind the detached remainder across cooperative turns.
    ledger.seal(Unit {
        instance: "plane-mcp".into(),
        status: 200,
        request_id: total as u64 + 1,
        arrived_ms: now_ms(),
        plane_audits: vec![(
            busbar_plugin_sdk::plane::AUDIT_APPLIED,
            "tools/call".into(),
            "later-tool".into(),
        )],
        ..Unit::default()
    });
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (true, INTAKE_BLOCK_CAP)
    );
    assert_eq!(
        lock(ledger.intake_shard()).blocks.len(),
        1,
        "bounded turns must leave later partial blocks on their shard until the snapshot drains"
    );
    assert_eq!(lock(&ledger.intake_drain).detached.len(), 1);
    // Full synchronous flushing must include both the old snapshot and new shard arrivals.
    crate::journal::fixture::run(ledger.drain_intake());
    assert!(ledger.plane_rows_drained());
    let rows = ledger.audit_from("", 0, total + 100).expect("audit");
    assert_eq!(rows.len(), total + 1);
    assert!(rows.last().expect("last row").2.contains("later-tool"));
    assert_eq!(ledger.state().seq, total as u64 + 1);
}

#[test]
fn notary_intake_yields_without_losing_detached_blocks() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.notary_live.store(true, Ordering::Release);
    for request_id in 1..=600 {
        ledger.seal(Unit {
            instance: "llm".into(),
            status: 200,
            request_id,
            ..Unit::default()
        });
    }
    crate::journal::fixture::run(async {
        tokio::join!(biased; ledger.flush_intake_async(), async {
            assert_eq!(ledger.state().seq, INTAKE_BLOCK_CAP as u64);
            assert_eq!(ledger.intake_len.load(Ordering::Acquire), 600 - INTAKE_BLOCK_CAP);
        });
    });
    assert_eq!(ledger.state().seq, 600);
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
    assert!(lock(&ledger.intake_drain).detached.is_empty());
}

#[test]
fn notary_intake_returns_with_continuous_arrivals() {
    use std::future::Future;
    use std::task::Poll;

    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.notary_live.store(true, Ordering::Release);
    let enqueue = || {
        for _ in 0..INTAKE_BLOCK_CAP {
            ledger.seal(Unit {
                instance: "llm".into(),
                status: 200,
                ..Unit::default()
            });
        }
    };
    for _ in 0..3 {
        enqueue();
    }
    crate::journal::fixture::run(async {
        let mut drain = std::pin::pin!(ledger.flush_intake_async());
        let mut turns = 0;
        std::future::poll_fn(|cx| {
            turns += 1;
            assert!(
                turns <= 3,
                "new arrivals must not extend the initial drain budget"
            );
            match drain.as_mut().poll(cx) {
                Poll::Pending => {
                    assert_eq!(ledger.state().seq, (turns * INTAKE_BLOCK_CAP) as u64);
                    // Replace every sealed block before the next poll: intake never goes idle.
                    enqueue();
                    assert_eq!(
                        ledger.intake_len.load(Ordering::Acquire),
                        3 * INTAKE_BLOCK_CAP
                    );
                    Poll::Pending
                }
                Poll::Ready(()) => Poll::Ready(()),
            }
        })
        .await;
        assert_eq!(turns, 3);
    });
    assert_eq!(ledger.state().seq, (3 * INTAKE_BLOCK_CAP) as u64);
    assert_eq!(
        ledger.intake_len.load(Ordering::Acquire),
        2 * INTAKE_BLOCK_CAP
    );
    // Returning to the notary's stamp/commit phase must not lose the later arrivals.
    ledger.flush_intake();
    assert_eq!(ledger.state().seq, (5 * INTAKE_BLOCK_CAP) as u64);
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
    assert_eq!(ledger.intake_bytes.load(Ordering::Acquire), 0);
}

#[test]
fn intake_bytes_follow_partial_drains_and_later_arrivals() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.notary_live.store(true, Ordering::Release);
    let total = 2 * INTAKE_BLOCK_CAP + 24;
    let sizes: Vec<usize> = (1..=total as u64)
        .map(|request_id| {
            let unit = Unit {
                instance: "llm".into(),
                status: 200,
                request_id,
                key: Some("k".repeat(request_id as usize % 17 + 1)),
                classes: vec![("input".into(), request_id * 123_456)],
                ..Unit::default()
            };
            let bytes = chain::unit_bytes(&unit);
            ledger.seal(unit);
            bytes
        })
        .collect();
    assert_eq!(
        ledger.intake_bytes.load(Ordering::Acquire),
        sizes.iter().sum::<usize>()
    );
    assert_eq!(ledger.flush_intake_blocks(1), INTAKE_BLOCK_CAP);
    assert_eq!(
        ledger.intake_bytes.load(Ordering::Acquire),
        sizes[INTAKE_BLOCK_CAP..].iter().sum::<usize>()
    );

    // Arrivals after detachment remain reserved while older blocks finish first.
    let later = Unit {
        instance: "llm".into(),
        status: 200,
        request_id: total as u64 + 1,
        key: Some("later arrival".into()),
        ..Unit::default()
    };
    let later_bytes = chain::unit_bytes(&later);
    ledger.seal(later);
    assert_eq!(
        ledger.intake_bytes.load(Ordering::Acquire),
        sizes[INTAKE_BLOCK_CAP..].iter().sum::<usize>() + later_bytes
    );
    assert_eq!(ledger.flush_intake_blocks(1), INTAKE_BLOCK_CAP);
    assert_eq!(
        ledger.intake_bytes.load(Ordering::Acquire),
        sizes[2 * INTAKE_BLOCK_CAP..].iter().sum::<usize>() + later_bytes
    );
    assert_eq!(ledger.flush_intake_blocks(1), total - 2 * INTAKE_BLOCK_CAP);
    assert_eq!(ledger.intake_bytes.load(Ordering::Acquire), later_bytes);
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 1);
    assert_eq!(ledger.flush_intake_blocks(1), 1);
    assert_eq!(ledger.intake_bytes.load(Ordering::Acquire), 0);
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
    assert_eq!(ledger.state().seq, total as u64 + 1);
}

#[test]
fn p0_6_omitted_usage_class_does_not_block_budget_admission_or_live_session() {
    let sheet = RateCard {
        lanes: vec![(
            "m".to_owned(),
            vec![
                ("input".to_owned(), 2_000_000),
                ("output".to_owned(), 8_000_000),
            ],
        )],
        fee_minor: 0,
        session_fee_minor: 0,
        invalid_fees: false,
    };
    let group = Group {
        name: "g".into(),
        parent: None,
        limits: vec![Limit::new(Metric::Budget, 500, Some(Per::Day))],
    };
    let ledger = Ledger::new(vec![("llm".into(), sheet)], vec![group]);
    let now = now_ms();
    let unit = Unit {
        arrived_ms: now,
        instance: "llm".into(),
        member: Some("m".into()),
        group: Some("g".into()),
        money: true,
        status: 200,
        classes: vec![
            ("input".into(), 100 * MICROS as u64),
            ("tool_use_prompt_tokens".into(), 50 * MICROS as u64),
        ],
        ..Unit::default()
    };
    assert!(
        !ledger.budget_dried(Some("g"), &unit),
        "omitted usage class must not prematurely dry a live session"
    );
    ledger.seal(unit);
    ledger.flush_intake();
    let admitted = ledger.admit(Some("g"), true);
    assert!(
        admitted.is_ok(),
        "omitted usage class in settled spend must not block budget admission: {:?}",
        admitted.err()
    );
}

/// A ledger whose notary is live over `store`.
fn live_over(store: Arc<crate::store::CoreStore>) -> Arc<Ledger> {
    let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
    ledger.attach_journal_store(store).expect("attach");
    ledger.notary_live.store(true, Ordering::Release);
    ledger
}

/// Ends one unit per resource, each leaving the one audit row a tool call leaves, and queues those rows for the writer.
fn queue_rows(ledger: &Ledger, resources: impl IntoIterator<Item = String>) {
    for (i, resource) in resources.into_iter().enumerate() {
        ledger.seal(Unit {
            instance: "plane-mcp".into(),
            status: 200,
            request_id: i as u64 + 1,
            arrived_ms: now_ms(),
            key: Some("k".repeat(64)),
            plane_audits: vec![(
                busbar_plugin_sdk::plane::AUDIT_APPLIED,
                "tools/call".into(),
                resource,
            )],
            ..Unit::default()
        });
    }
    ledger.flush_intake();
}

/// `store` read by a fresh ledger holds exactly `rows` rows, each linked to the one before it.
fn assert_replays(store: Arc<crate::store::CoreStore>, rows: usize) {
    let reader = Ledger::default();
    reader
        .attach_journal_store(store)
        .expect("the stored chain replays");
    let read = reader.audit_from("", 0, rows + 100).expect("audit");
    assert_eq!(read.len(), rows, "every row once");
    let verified = reader.verify();
    assert!(verified.contains(r#""ok":true"#), "{verified}");
}

#[test]
fn rows_queued_during_a_commit_are_written_by_the_same_drain() {
    let (store, held) = crate::journal::fixture::store("plane-writer-pulls");
    let ledger = live_over(Arc::clone(&store));
    queue_rows(&ledger, (0..64).map(|i| format!("first-{i}")));
    let (arrived, go) = lock(&held).hold();
    let worker = Arc::clone(&ledger);
    let drain = std::thread::spawn(move || crate::journal::fixture::run(worker.drain_plane_step()));
    arrived
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the first commit");
    queue_rows(&ledger, (0..100).map(|i| format!("later-{i}")));
    go.send(()).expect("release the store");
    assert_eq!(
        drain.join().expect("drain"),
        (true, 164),
        "the writer must not stop and wait to be handed what is already queued"
    );
    assert!(ledger.plane_rows_drained());
    assert_replays(store, 164);
}

#[test]
fn a_drain_turn_of_queued_rows_is_one_commit() {
    let (store, held) = crate::journal::fixture::store("plane-group-commit");
    let ledger = live_over(Arc::clone(&store));
    queue_rows(&ledger, (0..256).map(|i| format!("tool-{i}")));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&commits);
    lock(&held).on_commit = Some(Box::new(move |keys: &[Vec<u8>]| {
        lock(&seen).push(keys.len());
        None
    }));
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (true, 256)
    );
    assert_eq!(*lock(&commits), [256]);
    lock(&held).on_commit = None;
    assert_replays(store, 256);
}

#[test]
fn rows_past_the_stores_commit_size_are_split_across_commits() {
    // The widest resource a plane may name, escaped twice over, on the smallest commit a store may declare.
    let (store, held) = crate::journal::fixture::bounded_store("plane-commit-size", true);
    let store = store.expect("the fixture opens");
    lock(&held).page_cap = Some(16);
    let ledger = live_over(Arc::clone(&store));
    queue_rows(&ledger, (0..64).map(|_| "\u{1}".repeat(256)));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&commits);
    lock(&held).on_commit = Some(Box::new(move |keys: &[Vec<u8>]| {
        lock(&seen).push(keys.len());
        None
    }));
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (true, 64),
        "a batch the store can never take must not hold the queue"
    );
    lock(&held).on_commit = None;
    let sizes = lock(&commits).clone();
    assert!(
        sizes.len() > 1 && sizes.iter().all(|&rows| rows > 1),
        "split by size, not row by row: {sizes:?}"
    );
    assert_replays(store, 64);
}

#[test]
fn a_batch_the_store_refuses_is_written_row_by_row() {
    use busbar_plugin_sdk::fail::{refused, Fail};

    let (store, held) = crate::journal::fixture::store("plane-batch-refused");
    let ledger = live_over(Arc::clone(&store));
    queue_rows(&ledger, (0..3).map(|i| format!("tool-{i}")));
    lock(&held).on_commit = Some(Box::new(|keys: &[Vec<u8>]| {
        (keys.len() > 1).then(|| Err(Fail::refused_because(refused::R_DENIED, "one at a time")))
    }));
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (true, 3),
        "one refused batch must not hold every row behind it"
    );
    lock(&held).on_commit = None;
    assert_replays(store, 3);
}

#[test]
fn a_batch_neither_answered_nor_readable_is_kept_and_written_once() {
    let (store, held) = crate::journal::fixture::store("plane-batch-unsure");
    let ledger = live_over(Arc::clone(&store));
    queue_rows(&ledger, (0..3).map(|i| format!("tool-{i}")));
    {
        // The commit applies, its three answers are lost, and the read that would tell fails too.
        let mut kept = lock(&held);
        kept.lose = 3;
        kept.reads.push_back(true);
    }
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (false, 0)
    );
    assert_eq!(lock(&ledger.plane_audit.0).queued.len(), 3);
    assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 3);
    queue_rows(&ledger, ["later".to_owned()]);
    assert_eq!(
        crate::journal::fixture::run(ledger.drain_plane_step()),
        (true, 4)
    );
    assert!(ledger.plane_rows_drained());
    assert_replays(store, 4);
}

#[test]
fn a_dropped_drain_neither_loses_nor_repeats_the_rows_being_written() {
    let (store, held) = crate::journal::fixture::store("plane-drain-dropped");
    let ledger = live_over(Arc::clone(&store));
    queue_rows(&ledger, (0..64).map(|i| format!("tool-{i}")));
    let (arrived, go) = lock(&held).hold();
    let left = crate::journal::fixture::run(busbar_host::carriers::within(
        std::time::Duration::from_millis(50),
        ledger.drain_plane_step(),
    ));
    assert_eq!(left, None, "the caller leaves while the commit is out");
    arrived
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("the commit");
    go.send(()).expect("release the store");
    crate::journal::fixture::run(ledger.drain_plane_rows_async()).expect("drained");
    assert!(ledger.plane_rows_drained());
    assert_replays(store, 64);
}

#[test]
fn a_new_request_is_held_back_for_a_bounded_time_and_refused_at_the_bound() {
    let (store, _held) = crate::journal::fixture::store("plane-pace-bounds");
    let ledger = live_over(store);
    for _ in 1..PLANE_PACE_AT {
        assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
    }
    assert!(!ledger.plane_rows_crowded());
    assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
    assert!(ledger.plane_rows_crowded());
    // No writer runs here: the wait ends by itself, and the request is still admitted below the bound.
    let began = std::time::Instant::now();
    crate::journal::fixture::run(ledger.pace_plane_rows());
    assert!(began.elapsed() >= std::time::Duration::from_millis(PLANE_PACE_MS.0));
    assert!(ledger.admit(None, false).is_ok());
    // At the bound nothing waits: admission fails closed at once, and running requests still have room for their rows.
    for _ in PLANE_PACE_AT..PLANE_SHUT_AT {
        assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
    }
    assert!(!ledger.plane_rows_crowded());
    assert!(ledger.admit(None, false).is_err());
    for _ in PLANE_SHUT_AT..PLANE_ROWS_MAX {
        assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
    }
    assert_eq!(ledger.try_reserve_plane_row(), Err(()));
}

/// Each counter every request writes has its cache line to itself: no other counter and no flag every request reads is on it.
#[test]
fn the_counters_every_request_writes_have_cache_lines_of_their_own() {
    use std::mem::offset_of;

    const LINE: usize = 128;
    assert_eq!(align_of::<AlignedAtomicUsize>(), LINE);
    assert_eq!(size_of::<AlignedAtomicUsize>(), LINE);
    assert_eq!(align_of::<Ledger>() % LINE, 0);
    let written = [
        offset_of!(Ledger, intake_len),
        offset_of!(Ledger, intake_bytes),
        offset_of!(Ledger, active_journal),
    ];
    let read = [
        offset_of!(Ledger, notary_live),
        offset_of!(Ledger, records_discard),
        offset_of!(Ledger, audit_headless),
        offset_of!(Ledger, journal_full),
    ];
    for (i, at) in written.iter().enumerate() {
        assert_eq!(at % LINE, 0);
        let mut others = written[i + 1..].iter().chain(&read);
        assert!(others.all(|other| other / LINE != at / LINE));
    }
}

/// A served unit whose key and usage name its request.
fn told(request_id: u64) -> Unit {
    Unit {
        instance: "llm".into(),
        status: 200,
        request_id,
        key: Some(format!("vk_{request_id}")),
        classes: vec![("input".into(), request_id * 1_000)],
        ..Unit::default()
    }
}

/// Where each unit of this thread's shard is queued.
fn queued_at(ledger: &Ledger) -> Vec<usize> {
    let mut at = Vec::new();
    for item in lock(ledger.intake_shard()).blocks.iter().flatten() {
        at.push(std::ptr::from_ref::<Unit>(&item.0).addr());
    }
    at
}

/// The sealed records hold the units `1..=count`, each once and with its own content.
fn assert_told(ledger: &Ledger, count: u64) {
    let state = ledger.state();
    let mut sealed: Vec<&Unit> = state.sealed.iter().map(|sealed| &sealed.unit).collect();
    sealed.sort_unstable_by_key(|unit| unit.request_id);
    assert_eq!(sealed.len() as u64, count);
    for (unit, request_id) in sealed.into_iter().zip(1..) {
        let own = told(request_id);
        assert_eq!(unit.request_id, request_id);
        assert_eq!((&unit.key, &unit.classes), (&own.key, &own.classes));
    }
}

/// A drained block gives the boxes of its units back, emptied, and the next units queue in them.
#[test]
fn the_next_units_queue_in_the_boxes_of_the_sealed_ones() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.notary_live.store(true, Ordering::Release);
    let block = INTAKE_BLOCK_CAP as u64;
    (1..=block).for_each(|id| ledger.seal(told(id)));
    let first = queued_at(&ledger);
    assert_eq!(first.len(), INTAKE_BLOCK_CAP);
    ledger.flush_intake();
    {
        let shard = lock(ledger.intake_shard());
        let empty = Unit::default();
        assert!(shard.blocks.is_empty());
        assert_eq!(shard.boxes.len(), INTAKE_BLOCK_CAP);
        assert!(shard.boxes.iter().all(|left| **left == empty));
    }

    (block + 1..=2 * block).for_each(|id| ledger.seal(told(id)));
    let second = queued_at(&ledger);
    assert_eq!(second.len(), INTAKE_BLOCK_CAP);
    assert!(second.iter().all(|at| first.contains(at)));
    assert!(lock(ledger.intake_shard()).boxes.is_empty());
    ledger.flush_intake();
    assert_told(&ledger, 2 * block);
}

/// After a burst a shard keeps the boxes of one block, and the drain itself keeps none.
#[test]
fn a_burst_leaves_one_block_of_boxes_behind() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.notary_live.store(true, Ordering::Release);
    let burst = 5 * INTAKE_BLOCK_CAP as u64 + 3;
    (1..=burst).for_each(|id| ledger.seal(told(id)));
    ledger.flush_intake();
    let kept = lock(ledger.intake_shard()).boxes.len();
    assert_eq!(kept, INTAKE_SPARE_BLOCKS * INTAKE_BLOCK_CAP);
    assert!(lock(&ledger.intake_drain).spent.is_empty());
    assert_told(&ledger, burst);
}

/// Workers queue units while the drain empties the boxes of others: each unit is sealed once, as it was.
#[test]
fn units_queued_during_a_drain_keep_their_own_content() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.notary_live.store(true, Ordering::Release);
    let (workers, each) = (4_u64, 250_u64);
    assert!(workers * each <= RECORDS_MAX as u64);
    std::thread::scope(|threads| {
        let ledger = &ledger;
        let running: Vec<_> = (0..workers)
            .map(|worker| {
                let ids = worker * each + 1..=(worker + 1) * each;
                threads.spawn(move || ids.for_each(|id| ledger.seal(told(id))))
            })
            .collect();
        while running.iter().any(|worker| !worker.is_finished()) {
            ledger.flush_intake_blocks(1);
        }
    });
    ledger.flush_intake();
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
    assert_eq!(ledger.intake_bytes.load(Ordering::Acquire), 0);
    assert_told(&ledger, workers * each);
}

/// Requests admitted at once reach the journal's bound exactly, never pass it, and give every frame back.
#[test]
fn racing_admissions_stop_exactly_at_the_journals_bound() {
    let (ledger, _held) = chain::tests::kept("racing-admissions");
    ledger.notary_live.store(true, Ordering::Release);
    let bound = chain::HELD_MOST.0 / 8 * 7;
    std::thread::scope(|threads| {
        let ledger = &ledger;
        let admit = move || {
            let mut holds = Vec::new();
            loop {
                match ledger.admit(None, false) {
                    Ok(hold) => holds.push(hold),
                    Err(over) => {
                        assert!(over.stalled);
                        return holds;
                    }
                }
            }
        };
        let racing: Vec<_> = (0..8).map(|_| threads.spawn(admit)).collect();
        let holds: Vec<_> = racing.into_iter().map(|t| t.join().expect("t")).collect();
        assert_eq!(holds.iter().map(Vec::len).sum::<usize>(), bound);
        assert_eq!(ledger.active_journal.load(Ordering::Acquire), bound);
    });
    assert_eq!(ledger.active_journal.load(Ordering::Acquire), 0);
    assert!(ledger.admit(None, false).is_ok());
}

#[test]
fn a_zero_limit_lists_one_record_and_moves_the_cursor() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.seal(Unit {
        instance: "pools".into(),
        arrived_ms: 1,
        status: 200,
        ..Unit::default()
    });
    let page = ledger.records_checked("limit=0").expect("a page");
    assert!(!page.contains(r#""items":[]"#), "{page}");
    assert!(page.contains(r#""complete":true"#), "{page}");
}

#[test]
fn a_drain_ends_once_the_rows_present_at_its_start_are_written() {
    let (store, held) = crate::journal::fixture::store("plane-drain-bounded");
    let ledger = live_over(store);
    queue_rows(&ledger, (0..4).map(|i| format!("tool-{i}")));
    let later = Arc::downgrade(&ledger);
    // Each commit adds one more row, 64 in all, so a drain that waits for them still ends.
    let mut left = 64;
    lock(&held).on_commit = Some(Box::new(move |_: &[Vec<u8>]| {
        if left == 0 {
            return None;
        }
        left -= 1;
        if let Some(ledger) = later.upgrade() {
            ledger.seal(Unit {
                instance: "plane-mcp".into(),
                status: 200,
                arrived_ms: now_ms(),
                plane_audits: vec![(
                    busbar_plugin_sdk::plane::AUDIT_APPLIED,
                    "tools/call".into(),
                    "later".into(),
                )],
                ..Unit::default()
            });
        }
        None
    }));
    let drained = crate::journal::fixture::run(ledger.drain_plane_rows_async());
    let written = lock(&ledger.plane_audit.0).committed_rows;
    lock(&held).on_commit = None;
    assert_eq!(drained, Ok(()));
    assert_eq!(written, 4, "later rows must not hold the reader");
}
