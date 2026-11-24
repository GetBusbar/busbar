// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hold table of a made-up unit: reserve, settle, refund on failure, retry, and the races
//! between them. No name here is one core knows.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use busbar_contract::count::Count;

use super::*;

fn whole(n: i128) -> Count {
    Count::from_integer(n).unwrap()
}

fn cell(bucket: &str, window: u64) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window,
        unit: "widget_points".into(),
    }
}

fn leg(cell: &CellKey, cap: i128, settled: i128, estimate: i128) -> Leg {
    Leg {
        cell: cell.clone(),
        cap: whole(cap),
        settled: whole(settled),
        estimate: whole(estimate),
    }
}

#[test]
fn a_reservation_holds_its_estimate_until_released() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    let hold = windows.reserve(&[leg(&at, 100, 0, 30)]).unwrap();
    assert_eq!(windows.reserved(&at), whole(30));
    assert_eq!(hold.held(&at), whole(30));
    hold.release();
    assert_eq!(windows.reserved(&at), Count::ZERO);
    assert_eq!(windows.live_cells(), 0);
}

#[test]
fn a_reservation_that_would_pass_the_cap_is_refused_and_holds_nothing() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    let first = windows.reserve(&[leg(&at, 100, 40, 30)]).unwrap();
    // 40 settled + 30 held + 31 asked = 101 > 100.
    assert_eq!(
        windows.reserve(&[leg(&at, 100, 40, 31)]).unwrap_err(),
        HoldRefused { leg: 0 }
    );
    assert_eq!(windows.reserved(&at), whole(30));
    // Exactly the cap fits.
    let second = windows.reserve(&[leg(&at, 100, 40, 30)]).unwrap();
    assert_eq!(windows.reserved(&at), whole(60));
    drop(first);
    drop(second);
    assert_eq!(windows.reserved(&at), Count::ZERO);
}

#[test]
fn every_leg_is_held_or_none_is() {
    let windows = UnitWindows::new();
    let (minute, day) = (cell("team", 60), cell("team", 86_400));
    let (parent, other) = (cell("org", 60), cell("other", 60));
    // The third leg does not fit: the first two must not stay held.
    assert_eq!(
        windows
            .reserve(&[
                leg(&minute, 100, 0, 10),
                leg(&day, 1_000, 0, 10),
                leg(&parent, 5, 0, 10),
                leg(&other, 100, 0, 10),
            ])
            .unwrap_err(),
        HoldRefused { leg: 2 }
    );
    for at in [&minute, &day, &parent, &other] {
        assert_eq!(windows.reserved(at), Count::ZERO);
    }
    assert_eq!(windows.live_cells(), 0);
    let hold = windows
        .reserve(&[leg(&minute, 100, 0, 10), leg(&day, 1_000, 0, 10)])
        .unwrap();
    assert_eq!(windows.reserved(&minute), whole(10));
    assert_eq!(windows.reserved(&day), whole(10));
    drop(hold);
    assert_eq!(windows.live_cells(), 0);
}

#[test]
fn two_legs_on_one_window_are_judged_together() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    assert_eq!(
        windows
            .reserve(&[leg(&at, 100, 0, 60), leg(&at, 100, 0, 60)])
            .unwrap_err(),
        HoldRefused { leg: 1 }
    );
    assert_eq!(windows.reserved(&at), Count::ZERO);
    let hold = windows
        .reserve(&[leg(&at, 100, 0, 60), leg(&at, 100, 0, 40)])
        .unwrap();
    assert_eq!(windows.reserved(&at), whole(100));
    assert_eq!(hold.held(&at), whole(100));
}

#[test]
fn a_zero_estimate_holds_nothing_and_is_never_refused_here() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    // Already past its cap on settled counts: the caller's own rule refuses that, not the hold.
    let hold = windows.reserve(&[leg(&at, 100, 500, 0)]).unwrap();
    assert!(hold.is_empty());
    assert_eq!(windows.live_cells(), 0);
    assert!(UnitHold::empty(&windows).is_empty());
}

#[test]
fn a_failed_unit_gives_its_estimate_back_by_being_dropped() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    {
        let _hold = windows.reserve(&[leg(&at, 100, 0, 100)]).unwrap();
        assert!(windows.reserve(&[leg(&at, 100, 0, 1)]).is_err());
    }
    // The unit ended without settling anything: the whole window is free again.
    let again = windows.reserve(&[leg(&at, 100, 0, 100)]).unwrap();
    assert_eq!(windows.reserved(&at), whole(100));
    drop(again);
}

#[test]
fn a_panicking_unit_gives_its_estimate_back() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    let inside = Arc::clone(&windows);
    let held_at = at.clone();
    struct LostUnit;

    let outcome = std::thread::spawn(move || {
        let _hold = inside.reserve(&[leg(&held_at, 100, 0, 70)]).unwrap();
        assert_eq!(inside.reserved(&held_at), whole(70));
        std::panic::panic_any(LostUnit);
    })
    .join();
    let payload = outcome.expect_err("the worker panics while holding its reservation");
    assert!(payload.is::<LostUnit>(), "only the intended unwind counts");
    assert_eq!(windows.reserved(&at), Count::ZERO);
}

#[test]
fn a_retry_keeps_one_hold_and_resizes_it() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    let mut hold = windows.reserve(&[leg(&at, 100, 0, 60)]).unwrap();
    // The same estimate again: still 60 held, not 120 (which would not fit).
    hold.resize(&[leg(&at, 100, 0, 60)]).unwrap();
    assert_eq!(windows.reserved(&at), whole(60));
    // A larger estimate that fits once the present hold is counted as given back.
    hold.resize(&[leg(&at, 100, 0, 100)]).unwrap();
    assert_eq!(windows.reserved(&at), whole(100));
    // A smaller one frees the difference at once.
    hold.resize(&[leg(&at, 100, 0, 10)]).unwrap();
    assert_eq!(windows.reserved(&at), whole(10));
    let other = windows.reserve(&[leg(&at, 100, 0, 90)]).unwrap();
    // No room to grow: refused, and the present hold stands.
    assert_eq!(
        hold.resize(&[leg(&at, 100, 0, 11)]).unwrap_err(),
        HoldRefused { leg: 0 }
    );
    assert_eq!(hold.held(&at), whole(10));
    assert_eq!(windows.reserved(&at), whole(100));
    drop(other);
    drop(hold);
    assert_eq!(windows.live_cells(), 0);
}

#[test]
fn a_retry_in_the_next_window_moves_the_hold() {
    let windows = UnitWindows::new();
    let (first, next) = (cell("team", 60), cell("team", 120));
    let mut hold = windows.reserve(&[leg(&first, 100, 0, 80)]).unwrap();
    hold.resize(&[leg(&next, 100, 0, 80)]).unwrap();
    assert_eq!(windows.reserved(&first), Count::ZERO);
    assert_eq!(windows.reserved(&next), whole(80));
    assert_eq!(hold.held(&first), Count::ZERO);
}

#[test]
fn a_sum_that_leaves_the_count_range_is_refused() {
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    let huge = Leg {
        cell: at.clone(),
        cap: Count::MAX,
        settled: Count::MAX,
        estimate: whole(1),
    };
    assert_eq!(
        windows.reserve(&[huge]).unwrap_err(),
        HoldRefused { leg: 0 }
    );
    assert_eq!(windows.live_cells(), 0);
}

/// THE RACE, reserve against reserve: many units reserve one window at once. At no instant do
/// the live holds pass the cap, and every hold is given back.
#[test]
fn racing_reservations_never_hold_more_than_the_cap() {
    const THREADS: usize = 32;
    const ROUNDS: usize = 2_000;
    const CAP: i64 = 100;
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    let live = Arc::new(AtomicI64::new(0));
    let most = Arc::new(AtomicI64::new(0));
    let granted = Arc::new(AtomicU64::new(0));
    let start = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = (0..THREADS)
        .map(|worker| {
            let (windows, at) = (Arc::clone(&windows), at.clone());
            let (live, most) = (Arc::clone(&live), Arc::clone(&most));
            let (granted, start) = (Arc::clone(&granted), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                for round in 0..ROUNDS {
                    // Estimates of 1..=7, so the cap is met at uneven sums.
                    let estimate = 1 + ((worker + round) % 7) as i64;
                    let Ok(hold) =
                        windows.reserve(&[leg(&at, i128::from(CAP), 0, i128::from(estimate))])
                    else {
                        continue;
                    };
                    let now = live.fetch_add(estimate, Ordering::SeqCst) + estimate;
                    most.fetch_max(now, Ordering::SeqCst);
                    granted.fetch_add(1, Ordering::SeqCst);
                    std::thread::yield_now();
                    // The count of live holds drops before the hold does, so it never overstates.
                    live.fetch_sub(estimate, Ordering::SeqCst);
                    drop(hold);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(granted.load(Ordering::SeqCst) > 0);
    assert!(
        most.load(Ordering::SeqCst) <= CAP,
        "live holds reached {} over a cap of {CAP}",
        most.load(Ordering::SeqCst)
    );
    assert_eq!(windows.reserved(&at), Count::ZERO);
    assert_eq!(windows.live_cells(), 0);
}

/// THE RACE, reserve against settle, refund and retry, under the module's lock rule: the settled
/// count is guarded by one lock (the budget shard's stand-in), and every reservation, settlement
/// and release happens while it is held. Each unit reserves an estimate, then on one of three
/// paths: settles exactly its estimate, fails and settles nothing, or retries with a new estimate
/// and settles that. The window never settles past its cap, `settled + reserved` never passes it,
/// nothing is charged twice and nothing is left held.
#[test]
fn racing_reserve_settle_refund_and_retry_never_pass_the_cap_or_charge_twice() {
    const THREADS: usize = 32;
    const ROUNDS: usize = 1_500;
    const CAP: i128 = 5_000;
    let windows = UnitWindows::new();
    let at = cell("team", 60);
    // The ledger's settled count for the window, and what the units say they settled.
    let settled = Arc::new(Mutex::new(0i128));
    let charged = Arc::new(AtomicI64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let start = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = (0..THREADS)
        .map(|worker| {
            let (windows, at) = (Arc::clone(&windows), at.clone());
            let (settled, charged) = (Arc::clone(&settled), Arc::clone(&charged));
            let (refused, start) = (Arc::clone(&refused), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                for round in 0..ROUNDS {
                    let estimate = 1 + ((worker * 31 + round) % 9) as i128;
                    let admitted = {
                        let ledger = settled.lock().unwrap();
                        windows.reserve(&[leg(&at, CAP, *ledger, estimate)])
                    };
                    let Ok(mut hold) = admitted else {
                        refused.fetch_add(1, Ordering::SeqCst);
                        continue;
                    };
                    std::thread::yield_now();
                    match (worker + round) % 3 {
                        // Settle the estimate.
                        0 => {
                            let mut ledger = settled.lock().unwrap();
                            *ledger += estimate;
                            assert!(*ledger <= CAP, "settled {} over {CAP}", *ledger);
                            charged.fetch_add(estimate as i64, Ordering::SeqCst);
                            hold.release();
                        }
                        // Fail: nothing settles, the estimate comes back.
                        1 => {
                            let _ledger = settled.lock().unwrap();
                            drop(hold);
                        }
                        // Retry with another estimate, then settle that one (or fail if it no
                        // longer fits: the first hold stood, and is released unsettled).
                        _ => {
                            let again = 1 + ((worker + round * 7) % 9) as i128;
                            let mut ledger = settled.lock().unwrap();
                            if hold.resize(&[leg(&at, CAP, *ledger, again)]).is_ok() {
                                assert_eq!(hold.held(&at), whole(again));
                                *ledger += again;
                                assert!(*ledger <= CAP, "settled {} over {CAP}", *ledger);
                                charged.fetch_add(again as i64, Ordering::SeqCst);
                            }
                            hold.release();
                        }
                    }
                    // The invariant, read under the settled count's lock.
                    let ledger = settled.lock().unwrap();
                    let held = windows.reserved(&at);
                    assert!(
                        whole(*ledger).checked_add(held).unwrap() <= whole(CAP),
                        "settled {} + reserved {held:?} over {CAP}",
                        *ledger
                    );
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let ledger = *settled.lock().unwrap();
    // Every unit that settled was charged exactly once.
    assert_eq!(ledger, i128::from(charged.load(Ordering::SeqCst)));
    assert!(ledger <= CAP);
    // The workload asks for far more than the cap, so the cap did refuse.
    assert!(refused.load(Ordering::SeqCst) > 0);
    assert!(ledger > CAP - 9, "the cap was reachable: settled {ledger}");
    assert_eq!(windows.reserved(&at), Count::ZERO);
    assert_eq!(windows.live_cells(), 0);
}
