// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Internal carrier cost row, following `command_signal_cost`'s ignored-test convention.
//! The baseline is table occupancy in this binary, not a claim about another source revision.

use super::*;
use std::future::Future;
use std::task::{Context, Poll};

const PARTICIPANTS: usize = 64;
const HOLDS: usize = 256;
const WARMUP: usize = 1_000;
const SAMPLES: usize = 10_000;
const WATCH_BYTES: usize = 64 << 20;

/// Joins a live generation; opening a wire, waiting for readiness and scheduler work are not
/// part of this lookup/attach row. One ready poll also keeps allocation attribution on this thread.
fn join_ready(f: &Fixture, up: &UpstreamDef, key: &str, flags: u32) -> Attachment {
    let mut request = req(&f.budget, &f.authority, 1, key, flags);
    if flags & HOLD_FLAG != 0 {
        request.carrier = core_carrier::HTTP;
    }
    let mut future = std::pin::pin!(attach(f, up, request));
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(attached)) => attached,
        Poll::Ready(Err(error)) => {
            panic!("prepopulated channel refused a measured join: {error:?}")
        }
        Poll::Pending => panic!("prepopulated channel join must not wait in the cost row"),
    }
}

fn measure(f: &Fixture, up: &UpstreamDef, keys: &[String], flags: u32, holds: usize) {
    for index in 0..WARMUP {
        drop(join_ready(f, up, &keys[index % keys.len()], flags));
    }
    let mut elapsed = Vec::with_capacity(SAMPLES);
    let mut allocated = Vec::with_capacity(SAMPLES);
    let opened = f.wires.opened.load(Ordering::SeqCst);
    for index in 0..SAMPLES {
        let key = &keys[index % keys.len()];
        crate::ThreadAllocated::reset();
        let start = Instant::now();
        let attached = join_ready(f, up, key, flags);
        let time = start.elapsed();
        let bytes = crate::ThreadAllocated::bytes();
        // Teardown and recording are outside both measurement windows.
        drop(attached);
        elapsed.push(time.as_nanos());
        allocated.push(bytes);
    }
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), opened);
    elapsed.sort();
    allocated.sort();
    let total: u64 = allocated.iter().sum();
    eprintln!(
        "hold_channel_attach_cost: owner=busbar participants={PARTICIPANTS} holds={holds} table_entries={} join={} samples={SAMPLES} p50_ns={} p99_ns={} allocated_bytes_p50={} allocated_bytes_p99={} allocated_bytes_per_op={:.2} watch_lines={HOLDS} watch_bytes={WATCH_BYTES}",
        PARTICIPANTS + holds,
        if flags & HOLD_FLAG == 0 { "participant" } else { "hold" },
        elapsed[SAMPLES / 2], elapsed[SAMPLES * 99 / 100],
        allocated[SAMPLES / 2], allocated[SAMPLES * 99 / 100], total as f64 / SAMPLES as f64,
    );
}

/// Full-table lookup plus attachment cost. Keep all channels and their fake wire endpoints
/// alive, and finish each hold's first-message handshake before measuring. The first row is a
/// 64-participant/zero-hold occupancy baseline; the second measures the same participant join
/// with 256 holds also present. The third measures a hold join at that full occupancy.
/// Allocations are jemalloc thread-allocated bytes, not allocation-event counts.
#[tokio::test(flavor = "current_thread")]
#[ignore = "internal cost row: run only in the coordinated single performance candidate"]
async fn hold_channel_attach_cost() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    f.account.watch_limits(HOLDS, WATCH_BYTES);
    f.driver = f
        .driver
        .with_watch_limits(std::collections::HashMap::from([(
            up.name.clone(),
            super::super::watch::Limits {
                lists: HOLDS,
                resources: 32,
            },
        )]));
    let participant_keys: Vec<_> = (0..PARTICIPANTS)
        .map(|i| format!("participant-{i}"))
        .collect();
    let hold_keys: Vec<_> = (0..HOLDS).map(|i| format!("watch-{i}")).collect();
    let units: Vec<_> = (0..PARTICIPANTS).map(|_| f.account.unit()).collect();
    let mut participants = Vec::with_capacity(PARTICIPANTS);
    let mut holds = Vec::with_capacity(HOLDS);
    let mut remotes = Vec::with_capacity(PARTICIPANTS + HOLDS);
    for (key, unit) in participant_keys.iter().zip(&units) {
        let mut attached = attach(&f, &up, req(unit, &f.authority, 1, key, 0))
            .await
            .unwrap();
        attached.ready(&[]).unwrap();
        participants.push(attached);
        remotes.push(f.remotes.recv().await.unwrap());
    }
    tokio::task::yield_now().await;
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), PARTICIPANTS);
    measure(&f, &up, &participant_keys, 0, 0);

    for key in &hold_keys {
        let mut request = req(&f.budget, &f.authority, 1, key, HOLD_FLAG);
        request.carrier = core_carrier::HTTP;
        let caller = f.who.caller();
        let pending = f.driver.attach(&caller, &up, request);
        tokio::pin!(pending);
        let mut remote = tokio::select! {
            result = &mut pending => panic!("hold completed before its first frame: {}", result.is_ok()),
            remote = f.remotes.recv() => remote.unwrap(),
        };
        remote.says("ready").await;
        let held = timeout(WAIT, &mut pending).await.unwrap().unwrap();
        assert_eq!(held.slot, 0);
        holds.push(held);
        remotes.push(remote);
    }
    tokio::task::yield_now().await;
    assert_eq!(participants.len(), PARTICIPANTS);
    assert_eq!(holds.len(), HOLDS);
    assert_eq!(remotes.len(), PARTICIPANTS + HOLDS);
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), PARTICIPANTS + HOLDS);
    measure(&f, &up, &participant_keys, 0, HOLDS);
    measure(&f, &up, &hold_keys, HOLD_FLAG, HOLDS);
}
