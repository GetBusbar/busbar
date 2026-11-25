// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What filling a bounded list costs. The counts are `stats_alloc`'s over the shipped allocator,
//! process-wide, so the binary has no test harness (`harness = false`, [`main_thread`]): the test
//! runs on the main thread with no other thread in the process.

mod main_thread;

use stats_alloc::StatsAlloc;
#[cfg(target_env = "msvc")]
use std::alloc::System as Base;
#[cfg(not(target_env = "msvc"))]
use tikv_jemallocator::Jemalloc as Base;

use busbar_contract::{bounded::BoundedVec, bounded::MAX_LEGS};

/// The shipped allocator (jemalloc), counted process-wide by `stats_alloc`.
#[global_allocator]
static ALLOCATOR: StatsAlloc<Base> = StatsAlloc::new(Base);

/// Allocations and reallocations so far, the two the old counter summed.
fn allocations() -> usize {
    let stats = ALLOCATOR.stats();
    stats.allocations + stats.reallocations
}

/// An empty list is free.
fn an_untouched_bounded_list_allocates_nothing() {
    let before = allocations();
    let list: BoundedVec<u8, MAX_LEGS> = BoundedVec::new();
    let after = allocations();
    assert!(list.is_empty());
    assert_eq!(after - before, 0, "an empty bounded list allocated");
}

/// Filling one to its declared capacity is one allocation, not a doubling sequence.
fn filling_a_bounded_list_to_capacity_takes_one_allocation() {
    let mut list: BoundedVec<u8, MAX_LEGS> = BoundedVec::new();

    let before = allocations();
    for i in 0..MAX_LEGS {
        list.push(u8::try_from(i).expect("the ceiling fits in a byte"))
            .expect("every push is under the ceiling");
    }
    let after = allocations();

    assert_eq!(list.len(), MAX_LEGS);
    assert!(
        after - before <= 1,
        "filling a bounded list to its declared capacity took {} allocations",
        after - before
    );
}

fn main() {
    main_thread::run(&[(
        "bounded_lists_allocate_exactly_what_their_capacity_says",
        bounded_lists_allocate_exactly_what_their_capacity_says,
    )]);
}

/// The two measurements, one after another on the main thread.
fn bounded_lists_allocate_exactly_what_their_capacity_says() {
    // The counts are process-wide: they hold only on the main thread of a binary with no test
    // harness thread beside it (libtest's main thread allocates while its test thread runs).
    assert_eq!(
        std::thread::current().name(),
        Some("main"),
        "measured beside a test harness thread"
    );
    an_untouched_bounded_list_allocates_nothing();
    filling_a_bounded_list_to_capacity_takes_one_allocation();
}
