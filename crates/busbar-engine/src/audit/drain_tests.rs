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
