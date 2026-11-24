// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::Barrier;

const CYCLES: usize = 20_000;
const CYCLES_RACE1: usize = 300_000;

fn one_lane() -> Arc<HealthState> {
    Arc::new(HealthState::new(vec![LaneData::for_test("m", "p", 4)]))
}

fn race(
    store: &Arc<HealthState>,
    reset: impl Fn(&HealthState),
    transition: impl Fn(&HealthState),
    observe: impl Fn(&HealthState, bool) -> bool + Send + Sync + 'static,
    once: bool,
    cycles: usize,
) -> usize {
    let start = Arc::new(Barrier::new(2));
    let end = Arc::new(Barrier::new(2));
    let done = Arc::new(AtomicBool::new(false));
    let bad = Arc::new(AtomicUsize::new(0));
    let reader = {
        let (store, start, end, done, bad) = (
            Arc::clone(store),
            Arc::clone(&start),
            Arc::clone(&end),
            Arc::clone(&done),
            Arc::clone(&bad),
        );
        std::thread::spawn(move || {
            for _ in 0..cycles {
                start.wait();
                loop {
                    let finished = done.load(Ordering::Acquire);
                    if observe(&store, finished) {
                        bad.fetch_add(1, Ordering::Relaxed);
                    }
                    if finished || once {
                        break;
                    }
                }
                end.wait();
            }
        })
    };
    for _ in 0..cycles {
        reset(store);
        done.store(false, Ordering::Release);
        start.wait();
        transition(store);
        done.store(true, Ordering::Release);
        end.wait();
    }
    reader.join().expect("reader thread");
    bad.load(Ordering::Relaxed)
}

#[test]
fn race1_a_fresh_trip_is_never_read_with_a_stale_cooldown() {
    let store = one_lane();
    let now = busbar_kernel::store::now();
    let bad = race(
        &store,
        |s| s.recover_lane(0, HealthState::now_secs()),
        |s| {
            let _ = s
                .unit
                .hard_down_all(lane_destination(0), HealthState::now_secs());
        },
        move |s, _| matches!(s.lane_breaker_state(0, now), BreakerState::Open { until } if until <= now),
        false,
        CYCLES_RACE1,
    );
    assert_eq!(
        bad, 0,
        "a cell tripped hard-down was decoded as an already-expired Open {bad} time(s)"
    );
}

#[test]
fn race2_a_just_closed_cell_is_never_denied() {
    let store = one_lane();
    let now = busbar_kernel::store::now();
    let bad = race(
        &store,
        |s| s.force_open_in("p", 0, 0),
        |s| s.recover_lane(0, HealthState::now_secs()),
        move |s, _| s.try_admit_breaker("p", 0, now).is_err(),
        true,
        CYCLES,
    );
    assert_eq!(
        bad, 0,
        "an expired-Open cell recovering to Closed refused its admission {bad} time(s)"
    );
}

#[test]
fn race3_a_refusal_carries_the_cooldown_that_refused_it() {
    let store = one_lane();
    let now = busbar_kernel::store::now();
    let bad = race(
        &store,
        |s| s.force_open_in("p", 0, 0),
        |s| {
            s.unit.hard_down_all(lane_destination(0), now);
        },
        // The acquire of 'finished' precedes this read, and the next reset
        // cannot happen until the reader reaches the end barrier.
        // Before the hard-down lands, the reset cell's expired Open admits one half-open
        // probe and refuses the reader's further reads with `ProbeInFlight`: that refusal
        // is the probe gate's, not the hard-down's. Once it lands, every refusal carries
        // the thirty minutes.
        move |s, finished| match s.try_admit_breaker("p", 0, now) {
            Ok(_) => finished,
            Err(Unavailable::ProbeInFlight) if !finished => false,
            Err(u) => u.recovery_hint_ms(now) != Some(1_800_000),
        },
        false,
        CYCLES,
    );
    assert_eq!(
        bad, 0,
        "a completed hard-down admitted a request or a refusal reported a short hint {bad} time(s)"
    );
}
