// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! B-OPEN, the session-table arm (IF §14, §6.5, §0 I5's stated exception; owner W1-A3). A session open is one
//! CAS on the session table's free list (insert) and an end is one more (remove); under 16-thread contention on
//! one instance that shared head is the only thing §6.5's failure branch changes (a per-thread-sharded free
//! list, the lookup untouched). This arm times exactly that: 16 threads open and end 32-byte sessions on **one**
//! table, passing half to the opening thread's partner (tokio's work-stealing shape). It prints the worst
//! per-thread median and p99 for opens, ends, and pairs. Each pair sample sums one session's measured open and end
//! durations and is recorded by the ending thread.
//!
//! The IF §14 gate (median ≤ 120 ns, p99 ≤ 1 µs per plane `request`+`end` or transport `begin`+drop pair) also
//! counts the session handle and the entry. The single-thread OK arm below measures that port path.
//! If the contended table arm alone fails the gate on the free-list CAS, the §6.5 branch is the next step (busbar-ffi's `slots.rs`, an owner-pinned file since UNSAFE-MIN
//! r3.1).
//!
//! `B_OPEN_PAIRS` sets the exact pairs per thread (default 1,000,000), run in rounds of up to 1,024 open sessions
//! per thread. An odd final round keeps the extra session on its opening thread. Zero skips the session-table arm.
//!
//! **The OK arm** (`ok_arm`, run first, one thread): a transport `begin` and the session handle's drop through the
//! port core calls. Its mark combines the same pair through busbar-ffi, the protections measured together
//! on the same opener answer and instance, and the measured noise. C-ALLOC gates heap calls per pair.

use std::hint::black_box;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use busbar_plugin_abi::host_side::answer::Answer;
use busbar_plugin_abi::host_side::entry::guard;
use busbar_plugin_abi::host_side::out_bufs::sync_out;
use busbar_plugin_abi::slots::{OwnedSlot, Slots};
use busbar_plugin_abi::transport::slot;
use busbar_plugin_abi::types::Status;
use busbar_plugin_bench::workers::{PhaseBarrier, run_workers};

mod ok_arm;

const THREADS: usize = 16;
const ROUND: usize = 1_024;

/// A 32-byte session state.
type Session = [u64; 4];
type TimedSession<'table> = (OwnedSlot<'table, Session>, u64);

/// B-OPEN's OK arm: one session opened and closed through the port, against the interface floor and the kept parts.
fn ok_arm() {
    let port = ok_arm::Port::open();
    let host = Arc::clone(port.begin().instance());
    let mut raw = ok_arm::Raw::open(&port);
    let floor = ok_arm::time(|| {
        let session = raw.with(|inst, _session, lease| ok_arm::Raw::begin(inst, lease));
        drop(black_box(session));
    });
    let ok = ok_arm::time(|| {
        drop(black_box(port.begin()));
    });
    // The same begin/drop pair with its host protections. Measuring them together keeps
    // fixture writes in both arms, while only this arm pays the TLS loan and its full wipe.
    let begin = u8::try_from(slot::begin).expect("transport begin entry");
    let (protected, protected_p90) = ok_arm::time(|| {
        let session = sync_out(1 << 20, |out| {
            let session = guard(host.slot, begin, out, |lease| {
                ok_arm::Raw::begin(&raw.inst, lease)
            })
            .expect("a guarded transport entry");
            let answer = Answer::parse_opener(Status::OK, black_box(out.bytes()))
                .expect("the fixture writes TOKEN and SESSION");
            black_box(answer);
            (session, Arc::clone(&host))
        });
        drop(black_box(session));
    });
    let overhead = (protected - floor.0).max(0.0);
    let kept = [(
        "entry guard, answer loan and wipe, opener validation, and host instance reference",
        overhead,
        overhead + (protected_p90 - protected),
    )];
    ok_arm::verdict("B-OPEN OK arm, transport begin + drop", ok, floor, &kept);
}

fn main() {
    ok_arm();
    let pairs = std::env::var("B_OPEN_PAIRS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000_usize);
    if pairs == 0 {
        println!("B-OPEN session table skipped (0 pairs per thread)");
        return;
    }
    let table: Slots<Session> = Slots::new();
    let handoff: Vec<Mutex<Vec<TimedSession<'_>>>> =
        (0..THREADS).map(|_| Mutex::new(Vec::new())).collect();
    let [
        open_median,
        open_p99,
        end_median,
        end_p99,
        pair_median,
        pair_p99,
    ] = run_workers(THREADS, |thread, phases| {
        worker(thread, pairs, &table, &handoff, phases)
    })
    .into_iter()
    .reduce(|worst, thread| std::array::from_fn(|i| worst[i].max(thread[i])))
    .expect("session-table workers");
    assert_eq!(table.count_live(), 0, "every session ended once");
    let cross_thread = pairs / 2;
    println!(
        "B-OPEN session table, {THREADS} threads on one table, {cross_thread} cross-thread ends per thread \
         ({pairs} pairs per thread): open median {open_median} ns p99 {open_p99} ns; \
         end median {end_median} ns p99 {end_p99} ns; pair median {pair_median} ns p99 {pair_p99} ns"
    );
}

/// In each round, open up to `ROUND` sessions and exchange half the tokens with the partner before ending them.
/// Returns the median and p99 for each of opens, ends, and pairs, in that order.
fn worker<'table>(
    thread: usize,
    pairs: usize,
    table: &'table Slots<Session>,
    handoff: &[Mutex<Vec<TimedSession<'table>>>],
    phases: &PhaseBarrier,
) -> Option<[u64; 6]> {
    let mut opens = Vec::with_capacity(pairs);
    let mut ends = Vec::with_capacity(pairs);
    let mut pair_samples = Vec::with_capacity(pairs);
    let mut mine = Vec::with_capacity(pairs.min(ROUND));
    let seed = thread as u64;
    let mut remaining = pairs;
    while remaining > 0 {
        let count = remaining.min(ROUND);
        phases.wait()?;
        for i in 0..count as u64 {
            let start = Instant::now();
            let token = table.insert([seed, i, 0, 0]);
            let open = nanos(start);
            opens.push(open);
            mine.push((token.expect("the session table is exhausted"), open));
        }
        let given = mine.split_off(count.div_ceil(2));
        *handoff[thread]
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = given;
        phases.wait()?;
        let taken = std::mem::take(
            &mut *handoff[thread ^ 1]
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for (owned, open) in mine.drain(..).chain(taken) {
            let start = Instant::now();
            let ended = owned.take();
            let end = nanos(start);
            assert!(ended.is_some(), "a session ends once");
            ends.push(end);
            pair_samples.push(open.saturating_add(end));
        }
        remaining -= count;
    }
    assert_eq!(pair_samples.len(), pairs, "every session pair was sampled");
    let (open_median, open_p99) = percentiles(opens);
    let (end_median, end_p99) = percentiles(ends);
    let (pair_median, pair_p99) = percentiles(pair_samples);
    Some([
        open_median,
        open_p99,
        end_median,
        end_p99,
        pair_median,
        pair_p99,
    ])
}

fn nanos(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn percentiles(mut samples: Vec<u64>) -> (u64, u64) {
    let len = samples.len();
    let (_, median, _) = samples.select_nth_unstable(len / 2);
    let median = *median;
    // floor(99 * len / 100) without multiplying the sample count.
    let (_, p99, _) = samples.select_nth_unstable(len - len.div_ceil(100));
    (median, *p99)
}
