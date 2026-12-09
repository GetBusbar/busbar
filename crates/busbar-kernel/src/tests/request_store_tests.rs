// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn labels(pool: &str) -> [(&str, &str); 5] {
    // The member set label is the word of the plane the series names (D287, D298).
    crate::test_hooks::bind_metric_words_plane_as("synthetic");
    [
        ("plane", "synthetic"),
        ("phase", "MountedResponseReady"),
        ("pool", pool),
        ("ingress_protocol", "test-wire"),
        ("outcome", "ok"),
    ]
}

pub(crate) fn missing_nonce_capacity_and_invalid_samples() {
    let unavailable = RequestStore::with_nonce(false, None);
    unavailable.register(labels("missing-nonce")).record(1.0);
    let state = lock(&unavailable.core.state);
    assert!(!state.cells[0].observed);
    assert_eq!(state.dropped[3], 1);
    drop(state);
    assert!(unavailable.snapshot(32).is_none());
    drop(unavailable);

    let store = RequestStore::new(false);
    store.register(labels("0")).record(f64::NAN);
    assert_eq!(lock(&store.core.state).dropped[0], 1);
    for index in 1..CAPACITY {
        store.register(labels(&index.to_string())).record(0.0);
    }
    let overflow = store.register(labels("over-capacity"));
    overflow.record(0.0);
    let state = lock(&store.core.state);
    assert_eq!(state.index.len(), CAPACITY);
    assert_eq!(state.dropped[2], 1);
    assert_eq!(
        state.cells.iter().filter(|cell| cell.observed).count(),
        CAPACITY
    );
    drop(state);
    let snapshot = store.snapshot(32).unwrap();
    assert_eq!(snapshot.omitted_identities, (CAPACITY - 32) as u64);
    assert_eq!(snapshot.dropped[0], 1);
    assert_eq!(snapshot.dropped[2], 1);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn full_length_declared_phase_round_trips_through_cell_and_scrape() {
    use busbar_contract::plane::metric_labels::{pair_ok, MAX_WORD, PRODUCER_DRIVE};

    static DRIVE_BYTES: [u8; MAX_WORD] = [b'd'; MAX_WORD];
    let drive = std::str::from_utf8(&DRIVE_BYTES).unwrap();
    assert!(pair_ok(PRODUCER_DRIVE, drive));
    let observed = drive.to_owned();
    let mut input = labels("long-drive");
    input[1].1 = &observed;
    assert!(parse_with_words(input, Some("pool"), Some("another_drive")).is_none());
    let parsed = parse_with_words(input, Some("pool"), Some(drive)).unwrap();
    drop(observed);

    let store = RequestStore::new(false);
    let cell = store.cell(&parsed).unwrap();
    store.target(cell, parsed.outcome).record(0.001);
    let snapshot = store.snapshot(32).unwrap();
    assert_eq!(snapshot.identities[0].phase, drive);
    assert_eq!(snapshot.identities[0].count, 1);
    assert_eq!(snapshot.dropped, [0; 6]);

    let mut output = Building::new();
    store.put(&mut output).unwrap();
    let count = output
        .iter()
        .find(|((_, name), _)| name.0 == REQUEST_COUNT)
        .unwrap();
    let sample = &count.1.values().next().unwrap().samples[0];
    assert_eq!(sample.value, "1");
    assert!(sample
        .labels
        .iter()
        .any(|(key, value)| key == "phase" && value == drive));
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn malformed_native_producer_words_count_as_unregistered_labels() {
    use crate::plane_driver::registry::{described_plane, publish_planes, DescribedPlane};
    use busbar_contract::plane::metric_labels::{MAX_WORD, MEMBER_SET_LABEL, PRODUCER_DRIVE};

    // Publishing native declarations changes the process-wide fallback used by other tests.
    const CHILD: &str = "BUSBAR_TEST_NATIVE_PRODUCER_WORDS";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::malformed_native_producer_words_count_as_unregistered_labels"
        );
        let (_, name) = full.split_once("::").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let store = RequestStore::new(false);
    let oversized = "d".repeat(MAX_WORD + 1);
    let invalid = ["", "bad\nword", "9drive", oversized.as_str()];
    for word in invalid {
        let plane = described_plane(&DescribedPlane {
            instance: "native-producer",
            section: "native-producer",
            kinds: &[],
            price_optional: &[],
            classes: &[],
            legacy: true,
            required_sections: &[],
            record_attributes: &[],
            protocols: &[],
            metric_labels: &[(MEMBER_SET_LABEL, "pool"), (PRODUCER_DRIVE, word)],
            member_paths: &[],
            set_paths: &[],
            want_keys: &[],
        });
        publish_planes(&[plane]);
        assert_eq!(crate::telemetry::producer_drive(), Some(word));
        let mut input = labels("native");
        input[1].1 = word;
        store.register(input).record(0.001);
    }
    store.register(labels("native")).record(0.001);
    let snapshot = store.snapshot(32).unwrap();
    assert_eq!(snapshot.dropped, [0, 0, 0, 0, 0, invalid.len() as u64]);
    assert_eq!(snapshot.identities.len(), 1);
    assert_eq!(
        snapshot.identities[0].phase,
        crate::telemetry::RESPONSE_READY
    );
    assert_eq!(snapshot.identities[0].count, 1);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn permutations_reuse_cells_and_refused_keys_reuse_targets() {
    let store = RequestStore::new(false);
    let original = labels("permuted");
    let mut reversed = original;
    reversed.reverse();
    let first = store.register(original);
    store.register(reversed).record(0.005);
    first.record(0.001);
    let before_refs = Arc::strong_count(&store.refusals[5]);
    for i in 0..1000 {
        store
            .register([("pool", i.to_string().as_str())])
            .record(0.0);
    }
    assert_eq!(Arc::strong_count(&store.refusals[5]), before_refs);
    assert_eq!(lock(&store.core.state).index.len(), 1);
    let snapshot = store.snapshot(32).unwrap();
    assert_eq!(snapshot.identities.len(), 1);
    assert_eq!(snapshot.identities[0].count, 2);
    assert_eq!(snapshot.identities[0].sum_us, 6000);
    assert_eq!(snapshot.dropped[5], 1000);
    assert_eq!(snapshot.omitted_identities, 0);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn retained_output_does_not_alias_the_reused_workspace() {
    let store = RequestStore::new(false);
    let target = store.register(labels("retained"));
    target.record(0.001);
    let first = store.snapshot(32).unwrap();
    target.record(0.005);
    let second = store.snapshot(32).unwrap();
    assert_eq!(first.identities[0].count, 1);
    assert_eq!(first.identities[0].sum_us, 1000);
    assert_eq!(second.identities[0].count, 2);
    assert_eq!(second.identities[0].sum_us, 6000);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn capture_contention_refuses_once_without_losing_observations() {
    let store = RequestStore::new(false);
    let target = store.register(labels("contended"));
    target.record(0.001);
    let workspace = lock(&store.core.workspace);
    assert!(store.snapshot(32).is_none());
    assert_eq!(store.core.busy[0].load(Ordering::Relaxed), 1);
    assert_eq!(store.core.busy[1].load(Ordering::Relaxed), 0);
    drop(workspace);
    let state = lock(&store.core.state);
    assert!(store.snapshot(32).is_none());
    assert_eq!(store.core.busy[1].load(Ordering::Relaxed), 1);
    assert_eq!(state.dropped, [0; 6]);
    drop(state);
    assert_eq!(store.snapshot(32).unwrap().identities[0].count, 1);
    let mut output = Building::new();
    store.put(&mut output).unwrap();
    let failures = output
        .iter()
        .find(|((_, name), _)| name.0 == "busbar_telemetry_request_capture_refusals_total")
        .unwrap()
        .1;
    let counts: Vec<_> = failures
        .values()
        .flat_map(|series| &series.samples)
        .map(|sample| sample.value.parse::<u64>().unwrap())
        .collect();
    assert_eq!(counts.iter().sum::<u64>(), 2);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn inactive_handles_preserve_cells_and_every_loss_counter() {
    let store = RequestStore::new(false);
    let valid = store.register(labels("inactive"));
    let invalid = store.register([("arbitrary", "invalid")]);
    store.core.active.store(false, Ordering::Relaxed);
    valid.record(f64::NAN);
    invalid.record(0.0);
    for reason in 0..6 {
        store.core.refused(reason);
    }
    let snapshot = store.snapshot(32).unwrap();
    assert!(snapshot.identities.is_empty());
    assert_eq!(snapshot.omitted_identities, 0);
    assert_eq!(snapshot.dropped, [0; 6]);
    store.core.active.store(true, Ordering::Relaxed);
    valid.record(0.001);
    assert_eq!(store.snapshot(32).unwrap().identities[0].count, 1);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn invalid_outcomes_mark_only_the_admitted_cohort_and_loss_saturates() {
    let store = RequestStore::new(false);
    let mut invalid = labels("invalid-outcome");
    invalid[4].1 = "not-an-outcome";
    let target = store.register(invalid);
    target.record(1.0);
    let snapshot = store.snapshot(32).unwrap();
    assert_eq!(snapshot.identities.len(), 1);
    assert_eq!(snapshot.identities[0].count, 0);
    assert_eq!(snapshot.dropped[0], 1);
    lock(&store.core.state).dropped[0] = u64::MAX;
    target.record(1.0);
    assert_eq!(store.snapshot(32).unwrap().dropped[0], u64::MAX);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn supported_layout_and_fixed_target_count_fit_the_adopted_compartments() {
    let store = RequestStore::new(false);
    assert_eq!(store.targets.len() * 5, CAPACITY * 5);
    assert_eq!(store.core.labels.len(), CAPACITY);
    assert!(store.reserved_bytes <= 32 * MIB);
    // Header is two usize reference counts in pinned std ArcInner; alignment is charged too.
    let payload = std::alloc::Layout::new::<PhaseTarget>();
    let header = std::alloc::Layout::new::<[usize; 2]>();
    let (allocation, _) = header.extend(payload).unwrap();
    assert!(allocation.pad_to_align().size() <= TARGET_CHARGE);
    #[cfg(not(target_env = "msvc"))]
    {
        let allocated = tikv_jemalloc_ctl::thread::allocatedp::read().unwrap();
        let before = allocated.get();
        let target = Arc::new(PhaseTarget {
            core: Arc::clone(&store.core),
            cell: 0,
            outcome: 0,
        });
        assert!(allocated.get() - before <= TARGET_CHARGE as u64);
        drop(target);
        let rejected = [("unregistered", "not-retained")];
        // The first registration folds the process plane list once (a one-time, leaked
        // allocation the registry makes on its first read); the steady state is measured.
        drop(store.register(rejected));
        let before = allocated.get();
        for _ in 0..1000 {
            drop(store.register(rejected));
        }
        assert_eq!(allocated.get(), before);
    }
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn capture_unwind_releases_the_only_workspace() {
    let store = RequestStore::new(false);
    store.register(labels("unwind")).record(0.001);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store.capture(|_, _, _, _, _| panic!("cancel output construction"));
    }));
    assert!(outcome.is_err());
    assert_eq!(store.snapshot(32).unwrap().identities[0].count, 1);
}

#[cfg(busbar_unit_tests = "d")]
#[test]
fn failed_reservation_terminates_without_publishing_an_arena() {
    const CHILD: &str = "BUSBAR_TEST_PHASE_FATAL_RESERVATION";
    if std::env::var_os(CHILD).is_some() {
        // Deterministic reserve failure proves the fatal branch, not physical-OOM injection.
        let _impossible = reserved::<u8>(usize::MAX);
        return;
    }
    let full = concat!(
        module_path!(),
        "::failed_reservation_terminates_without_publishing_an_arena"
    );
    let (_, name) = full.split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(!output.status.success());
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(output.status.signal(), Some(6)); // SIGABRT, not a caught Rust test panic.
    }
}

/// CAPACITY is 8192: a store takes 8192 distinct series, each recorded in its own cell, with no
/// series refused; the 8193rd distinct series is refused (`series_capacity`, counted once) and
/// takes no cell, while a series already held still records.
#[cfg(busbar_unit_tests = "d")]
#[test]
fn capacity_admits_n_and_refuses_n_plus_one() {
    assert_eq!(CAPACITY, 8192);
    let store = RequestStore::new(false);
    for index in 0..8192 {
        store.register(labels(&format!("cap-{index}"))).record(0.0);
    }
    {
        let state = lock(&store.core.state);
        assert_eq!(
            state.index.len(),
            8192,
            "8192 distinct series take a cell each"
        );
        assert_eq!(state.dropped[2], 0, "none of the 8192 is refused");
    }
    store.register(labels("cap-8192")).record(0.0);
    {
        let state = lock(&store.core.state);
        assert_eq!(state.index.len(), 8192, "the 8193rd takes no cell");
        assert_eq!(state.dropped[2], 1, "the 8193rd is refused at capacity");
    }
    store.register(labels("cap-0")).record(0.0);
    assert_eq!(
        lock(&store.core.state).dropped[2],
        1,
        "a series already held still records at capacity"
    );
}
