// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! B-SYNC: one sync call through the entry guard, incl. its REFUSED arm (IF §10.7, §14, §0 I5); owners W1-H0 and,
//! for the REFUSED arm through the auth adapter, W1-L5.
//!
//! The REFUSED arm's text path (round 16/17): an auth `verify` answering REFUSED with a 60-byte text costs one
//! `scrub::fail_text` on the worker: one snapshot load and one index scan, no lock, no free, and a `register`
//! rebuild on another thread never blocks it. This bench times that path on an instance with 1,024 bindings
//! registered (about 14 needles each): `Scrub::text` alone on one thread, then on 16 threads while a 17th
//! registers a changing value in a loop (a whole-index rebuild each time) both `fail_text` alone and the auth
//! adapter's REFUSED BAD_CREDENTIAL mapping to `Verdict::Rejected` (`adapters::auth::rejected`, the exact
//! function the adapter's `verify` runs on that answer). It prints the median and p99 per call and the clock's
//! own cost per timed call, for the IF §14 gate: median ≤ the OK arm plus `text` alone plus 22 ns, p99 ≤ 2 µs
//! with the rebuild thread running. A rebuild counts if its completed `Scrub::register` call overlaps the
//! interval from the start of any reader's first sample to the end of its last sample for a nonzero duration.
//! This includes overlapping rebuilds that finish after the last timed call. The fixture-driven REFUSED call
//! and the RMW counts join this file later.
//!
//! **The OK arm** (`ok_arm`, run first): a no-op transport `ingest` of 1 KiB through the port core calls (the
//! loader's adapter, the thread's answer loan, the entry guard, the answer's validation and decode), against a
//! mark derived in the same run: the same call straight through busbar-ffi, plus each kept protection timed alone,
//! plus the measured noise (`ok_arm/mod.rs`). The figure is recorded; C-ALLOC is the hard gate.
//!
//! `B_SYNC_CALLS` sets the positive number of calls per thread (default 1,000,000).

use busbar_plugin_bench::percentiles;
use std::hint::black_box;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::mpsc::{self, TryRecvError};
use std::time::Instant;

use busbar_plugin_loader::adapters::auth::rejected;
use busbar_plugin_sdk::auth::BAD_CREDENTIAL;
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::entry::guard;
use busbar_plugin_sdk::host_side::out_bufs::{BufQueues, HostOut, sync_out};
use busbar_plugin_sdk::host_side::scrub::{Scrub, fail_text};
use busbar_plugin_sdk::host_side::watch;
use busbar_plugin_sdk::plugin::__rt::host::OutLease;
use busbar_plugin_sdk::transport::{pack, slot};
use busbar_plugin_sdk::types::{Bytes, Status};
use busbar_ports::transport::TransportOut;

mod ok_arm;

const BINDINGS: u32 = 1_024;
const READERS: usize = 16;
/// A REFUSED BAD_CREDENTIAL text, 60 bytes, with no secret in it (the shape of a credential-stuffing flood).
const REFUSED: &str = "credential rejected: the signature does not verify (kid k7).";

/// B-SYNC's OK arm: one no-op `ingest` through the port, set against the interface floor and the kept protections.
fn ok_arm() {
    let kib = vec![7u8; 1024];
    let port = ok_arm::Port::open();
    let mut raw = ok_arm::Raw::open(&port);
    let floor = ok_arm::time(|| {
        raw.with(|_inst, session, lease| {
            black_box(pack::ingest(1, Bytes::new(black_box(&kib)), |call| {
                session.call(slot::ingest, call, lease)
            }));
        });
    });
    let mut session = port.begin();
    let ok = ok_arm::time(|| {
        port.port
            .ingest(&mut session, black_box(&kib), &mut |_o: TransportOut<
                '_,
            >| {})
            .expect("a no-op ingest answers OK");
    });
    let kept = protections();
    ok_arm::verdict("B-SYNC OK arm, transport ingest 1 KiB", ok, floor, &kept);
}

/// The kept protections of one sync crossing, each timed alone: (name, median, p90).
fn protections() -> Vec<(&'static str, f64, f64)> {
    watch::init();
    let mut empty = HostOut::default();
    let (g, gp) = ok_arm::time(|| {
        black_box(guard(3, 2, &mut empty, |_lease: &mut OutLease| ()));
    });
    let (l, lp) = ok_arm::time(|| {
        sync_out(1 << 20, |out| {
            black_box(out.capacity());
        });
    });
    let (p, pp) = ok_arm::time(|| {
        black_box(Answer::parse(Status::OK, black_box(&[])).is_ok());
    });
    // The hand-over of the pooled answer block (the lease that can grow): the guard with a held block, less the
    // guard alone, less the fixed lease the floor already pays.
    let mut held = BufQueues::global().acquire(1 << 20);
    let (gh, ghp) = ok_arm::time(|| {
        black_box(guard(3, 2, &mut held, |lease: &mut OutLease| lease.len()));
    });
    let mut block = [0_u8; 64];
    let (fx, _) = ok_arm::time(|| {
        black_box(OutLease::with_fixed(&mut block, |lease| lease.len()));
    });
    let hand_over = (gh - g - fx).max(0.0);
    vec![
        (
            "entry guard (owner, entry depth, migration denial, watchdog word, arena check)",
            g,
            gp,
        ),
        (
            "hand-over of the growable answer block",
            hand_over,
            hand_over + (ghp - gh),
        ),
        ("per-thread answer loan and its wipe", l, lp),
        ("answer validation", p, pp),
    ]
}

fn main() {
    let calls = match std::env::var("B_SYNC_CALLS") {
        Ok(value) => value
            .parse::<usize>()
            .expect("B_SYNC_CALLS must be a positive integer"),
        Err(std::env::VarError::NotPresent) => 1_000_000,
        Err(err) => panic!("invalid B_SYNC_CALLS: {err}"),
    };
    let max_calls = isize::MAX.unsigned_abs() / size_of::<u64>();
    assert!(
        (1..=max_calls).contains(&calls),
        "B_SYNC_CALLS must be between 1 and {max_calls}"
    );
    ok_arm();
    let scrub = Scrub::new();
    for slot in 0..BINDINGS {
        let value = format!("binding-{slot:04}-Zq8wLm3vT9xR2kP7");
        scrub.register(slot, &[value.as_bytes()]);
    }

    report("clock (an empty timed call)", calls, || {});
    report("Scrub::text alone, 60 bytes, 1 thread", calls, || {
        black_box(scrub.text(black_box(REFUSED)));
    });
    // 1A c1 (SA-10): the same count of bindings, every one sharing an issuer prefix (`sk-proj-`), against a
    // text that repeats that prefix: the matcher's work per text byte must not grow with the count.
    let shared = Scrub::new();
    for slot in 0..BINDINGS {
        let tail: String = (0..40)
            .map(|i| char::from(b'A' + ((slot as usize * 7 + i * 13) % 26) as u8))
            .collect();
        shared.register(slot, &[format!("sk-proj-{slot:04}-{tail}").as_bytes()]);
    }
    let prefixes = "sk-proj-".repeat(512);
    report(
        "Scrub::text alone, 60 bytes, 1 thread, 1,024 shared-prefix bindings",
        calls,
        || {
            black_box(shared.text(black_box(REFUSED)));
        },
    );
    report(
        "Scrub::holds, 4 KiB of the shared prefix, 1 thread, 1,024 shared-prefix bindings",
        (calls / 64).max(1),
        || {
            black_box(shared.holds(black_box(&prefixes)));
        },
    );
    report(
        "Scrub::holds, 4 KiB of the shared prefix, 1 thread, the 1,024 bindings above",
        (calls / 64).max(1),
        || {
            black_box(scrub.holds(black_box(&prefixes)));
        },
    );

    contended("fail_text", &scrub, calls, |scrub| {
        black_box(fail_text(scrub, black_box(REFUSED)));
    });
    contended(
        "auth adapter, REFUSED BAD_CREDENTIAL to Verdict::Rejected",
        &scrub,
        calls,
        |scrub| {
            black_box(rejected(BAD_CREDENTIAL, black_box(REFUSED), scrub));
        },
    );
}

/// `call` on 16 reader threads, `calls` times each, while a 17th thread rebuilds the index in a loop.
fn contended(name: &str, scrub: &Scrub, calls: usize, call: fn(&Scrub)) {
    // Both arms begin with the same 1,024 bindings. In particular, the first registration
    // in the second arm must rebuild even when the first arm completed exactly one.
    scrub.forget(BINDINGS);
    scrub.reclaim();
    let start = Mutex::new(());
    let (readers, rebuilds) = std::thread::scope(|scope| {
        let start = &start;
        // Dropping this guard unblocks the workers even if setup panics before every worker spawns.
        let gate = start.lock().expect("start gate");
        let (reader_running, readers_done) = mpsc::channel::<()>();
        let readers: Vec<_> = (0..READERS)
            .map(|_| {
                let samples = Vec::with_capacity(calls);
                let reader_running = reader_running.clone();
                scope.spawn(move || {
                    drop(start.lock().expect("start gate"));
                    let timing = timed(samples, calls, || call(scrub));
                    drop(reader_running);
                    timing
                })
            })
            .collect();
        let writer = scope.spawn(move || {
            drop(start.lock().expect("start gate"));
            let mut rebuilds = Vec::new();
            // The last reader signals completion by dropping its sender, including on panic.
            while matches!(readers_done.try_recv(), Err(TryRecvError::Empty)) {
                let value = format!("rotating-{:012}", rebuilds.len());
                let started = Instant::now();
                scrub.register(BINDINGS, &[value.as_bytes()]);
                rebuilds.push(started..Instant::now());
                scrub.reclaim();
            }
            rebuilds
        });
        drop(reader_running);
        drop(gate);
        let readers: Vec<_> = readers
            .into_iter()
            .map(|reader| reader.join().expect("reader thread"))
            .collect();
        (readers, writer.join().expect("rebuild thread"))
    });

    let overlap = rebuilds
        .iter()
        .filter(|rebuild| {
            readers
                .iter()
                .any(|(window, _)| rebuild.start.max(window.start) < rebuild.end.min(window.end))
        })
        .count();
    if overlap == 0 {
        println!(
            "B-SYNC REFUSED arm, {name}: inconclusive ({calls} calls per reader, no rebuild overlapped a reader loop)"
        );
        return;
    }
    let worst = readers
        .into_iter()
        .map(|(_, samples)| percentiles(samples))
        .fold((0, 0), |(worst_median, worst_p99), (median, p99)| {
            (worst_median.max(median), worst_p99.max(p99))
        });
    println!(
        "B-SYNC REFUSED arm, {name}, {READERS} reader threads: worst thread median {} ns, \
         p99 {} ns ({calls} calls each, {overlap} rebuilds overlapping reader-loop windows)",
        worst.0, worst.1
    );
}

/// The interval of the timed loop and one sample in nanoseconds per call.
fn timed(
    mut samples: Vec<u64>,
    calls: usize,
    mut call: impl FnMut(),
) -> (Range<Instant>, Vec<u64>) {
    let started = Instant::now();
    let mut start = started;
    let finished = loop {
        call();
        let end = Instant::now();
        samples.push(u64::try_from(end.duration_since(start).as_nanos()).unwrap_or(u64::MAX));
        if samples.len() == calls {
            break end;
        }
        start = Instant::now();
    };
    (started..finished, samples)
}

fn report(name: &str, calls: usize, call: impl FnMut()) {
    let (_, samples) = timed(Vec::with_capacity(calls), calls, call);
    let (median, p99) = percentiles(samples);
    println!("{name}: median {median} ns, p99 {p99} ns");
}
