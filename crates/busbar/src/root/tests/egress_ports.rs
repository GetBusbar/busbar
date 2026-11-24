// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_contract::clock::{Deadline, HostClock};
use busbar_kernel_egress::ports::{DestinationId, MemberPermits};

use super::tokio_sleep;

const A: DestinationId = DestinationId::new(0);
const B: DestinationId = DestinationId::new(1);
const FREE: DestinationId = DestinationId::new(2);

/// Permits as the plane seats build them: one semaphore of `n` slots per limited member.
fn permits<const N: usize>(limits: [(DestinationId, usize); N]) -> MemberPermits {
    MemberPermits::new(
        limits
            .into_iter()
            .map(|(d, n)| (d, Arc::new(tokio::sync::Semaphore::new(n)))),
    )
}

#[tokio::test]
async fn the_clock_reads_the_wall_a_monotonic_origin_and_sleeps_on_the_timer() {
    let clock = HostClock::system(tokio_sleep);
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let before = clock.now();
    assert!(
        (before.wall_ns / 1_000_000_000).abs_diff(wall) <= 1,
        "whole wall seconds"
    );
    let started = std::time::Instant::now();
    clock
        .sleep_until(Deadline::after(before, Duration::from_millis(20)))
        .await;
    assert!(started.elapsed() >= Duration::from_millis(20), "slept");
    assert!(
        clock.now().mono_ns >= before.mono_ns + 20_000_000,
        "monotonic, past the deadline it slept until"
    );
}

#[test]
fn a_limited_member_holds_its_slots_until_they_drop_and_an_unlimited_one_never_fills() {
    let permits = permits([(A, 1)]);
    let held = permits.try_acquire(A).expect("one slot");
    assert_eq!(held.destination(), A);
    assert!(permits.try_acquire(A).is_none(), "at capacity");
    drop(held);
    assert!(permits.try_acquire(A).is_some(), "freed on drop");
    let many: Vec<_> = (0..64).map(|_| permits.try_acquire(FREE)).collect();
    assert!(
        many.iter().all(Option::is_some),
        "no limit, never at capacity"
    );
}

#[tokio::test]
async fn a_waiter_takes_the_first_slot_freed_on_any_of_its_members() {
    let permits = std::sync::Arc::new(permits([(A, 1), (B, 1)]));
    let a = permits.try_acquire(A).expect("a's slot");
    let b = permits.try_acquire(B).expect("b's slot");
    let waiter = {
        let permits = std::sync::Arc::clone(&permits);
        tokio::spawn(async move {
            permits
                .acquire_any(&[A, B])
                .await
                .map(|(d, p)| (d, p.destination()))
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished(), "both members are full");
    drop(b);
    let got = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("woken")
        .expect("joined");
    assert_eq!(got, Some((B, B)), "the freed member's slot");
    drop(a);
}

#[tokio::test]
async fn a_wait_over_an_unlimited_member_answers_at_once() {
    let permits = permits([(A, 0)]);
    let got = tokio::time::timeout(Duration::from_secs(5), permits.acquire_any(&[A, FREE]))
        .await
        .expect("the unlimited member must be available")
        .map(|(d, _)| d);
    assert_eq!(got, Some(FREE));
}

#[tokio::test]
async fn the_queue_frees_one_permit_to_exactly_one_of_two_waiters() {
    let permits = std::sync::Arc::new(permits([(A, 1)]));
    let held = permits.try_acquire(A).expect("the one slot");
    let (woke, mut wakes) = tokio::sync::mpsc::unbounded_channel();
    let waiters: Vec<_> = (0..2)
        .map(|_| {
            let (permits, woke) = (std::sync::Arc::clone(&permits), woke.clone());
            tokio::spawn(async move {
                let got = permits.acquire_any(&[A]).await;
                let _ = woke.send(got);
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        wakes.try_recv().is_err(),
        "both waiters park on the full member"
    );

    drop(held);
    let first = tokio::time::timeout(Duration::from_secs(5), wakes.recv())
        .await
        .expect("exactly one waiter must win the freed slot")
        .expect("a waiter answered")
        .expect("the slot was handed over");
    assert_eq!(first.0, A);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        wakes.try_recv().is_err(),
        "while the winner holds the only slot, the surviving waiter must still be parked (no herd)"
    );
    assert!(
        permits.try_acquire(A).is_none(),
        "the single freed slot is held by the one winner — none left for a second dispatcher"
    );

    drop(first);
    let second = tokio::time::timeout(Duration::from_secs(5), wakes.recv())
        .await
        .expect("the survivor wins the slot the winner freed")
        .expect("a waiter answered")
        .expect("the slot was handed over");
    assert_eq!(second.0, A);
    for waiter in waiters {
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("both waiters resolve")
            .expect("joined");
    }
}

#[tokio::test]
async fn a_slot_freed_as_its_waiter_parks_is_not_lost() {
    for _ in 0..50 {
        let permits = std::sync::Arc::new(permits([(A, 1)]));
        let held = permits.try_acquire(A).expect("the one slot");
        let waiter = {
            let permits = std::sync::Arc::clone(&permits);
            tokio::spawn(async move { permits.acquire_any(&[A]).await })
        };
        tokio::task::yield_now().await;
        drop(held);
        let got = tokio::time::timeout(Duration::from_millis(400), waiter)
            .await
            .expect("the freed slot reaches the waiter inside the short wait")
            .expect("joined")
            .expect("the slot was handed over");
        assert_eq!(got.0, A);
    }
}
