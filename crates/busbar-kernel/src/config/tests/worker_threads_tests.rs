// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `advanced.worker_threads` and `BUSBAR_WORKER_THREADS` choose the data-plane worker count, in
//! 1.5.5's order: the variable, when set to a positive integer, wins over the key; the key wins
//! over `TOKIO_WORKER_THREADS`; with none of them, the cores this process may use.

use std::ffi::OsString;
use std::num::NonZeroUsize;

use super::sections::{
    data_workers, resolve_data_workers, WorkersFrom, MAX_WORKER_THREADS, TOKIO_WORKER_THREADS_ENV,
    WORKER_THREADS_ENV,
};

fn advanced(yaml: &str) -> Result<super::AdvancedCfg, String> {
    busbar_contract::yaml::from_str(yaml).map_err(|e| e.to_string())
}

fn no_variable(_: &str) -> Option<OsString> {
    None
}

fn variables(set: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let set: Vec<(String, OsString)> = set
        .iter()
        .map(|(n, v)| ((*n).to_owned(), OsString::from(*v)))
        .collect();
    move |name| {
        set.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
}

fn count(n: usize) -> Option<NonZeroUsize> {
    NonZeroUsize::new(n)
}

/// With no setting and no variable, the count is what the operating system says this process may
/// use (its affinity and, on Linux, the container's CPU quota).
#[test]
fn the_data_worker_count_is_the_cores_this_process_may_use() {
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    assert_eq!(data_workers(), available.min(MAX_WORKER_THREADS));
    assert!(data_workers() >= 1);
}

/// RED before UD-33: the key was read and thrown away.
#[test]
fn a_configuration_stating_3_resolves_to_3() {
    let carried = advanced("worker_threads: 3\n").expect("the key loads");
    assert_eq!(carried.worker_threads, count(3));
    let workers = resolve_data_workers(carried.worker_threads, no_variable, data_workers());
    assert_eq!(workers.count, 3);
    assert_eq!(workers.from, WorkersFrom::Setting);
    assert!(workers.notes.is_empty());
}

#[test]
fn absent_resolves_to_the_available_parallelism() {
    let carried = advanced("usage_flush_interval_ms: 100\n").expect("loads");
    assert_eq!(carried.worker_threads, None);
    let workers = resolve_data_workers(carried.worker_threads, no_variable, data_workers());
    assert_eq!(workers.count, data_workers());
    assert_eq!(workers.from, WorkersFrom::Available);
}

/// 1.5.5 (`main.rs`): `BUSBAR_WORKER_THREADS`, when it parses to a positive integer, wins over
/// `advanced.worker_threads`; the key wins over `TOKIO_WORKER_THREADS`.
#[test]
fn the_variable_wins_over_the_key_as_1_5_5_ruled() {
    let workers = resolve_data_workers(
        count(3),
        variables(&[(WORKER_THREADS_ENV, "5"), (TOKIO_WORKER_THREADS_ENV, "7")]),
        8,
    );
    assert_eq!(workers.count, 5);
    assert_eq!(workers.from, WorkersFrom::Variable(WORKER_THREADS_ENV));

    let workers = resolve_data_workers(count(3), variables(&[(TOKIO_WORKER_THREADS_ENV, "7")]), 8);
    assert_eq!(workers.count, 3, "the key wins over TOKIO_WORKER_THREADS");
    assert_eq!(workers.from, WorkersFrom::Setting);

    let workers = resolve_data_workers(None, variables(&[(TOKIO_WORKER_THREADS_ENV, "7")]), 8);
    assert_eq!(workers.count, 7, "TOKIO_WORKER_THREADS wins over the cores");
    assert_eq!(workers.from, WorkersFrom::Variable(TOKIO_WORKER_THREADS_ENV));
}

/// 1.5.5: a variable that is set but is not a positive integer is said and ignored (the next
/// source decides); its value is never echoed.
#[test]
fn a_variable_that_is_not_a_positive_integer_is_said_and_ignored() {
    for bad in ["0", "-2", "four", " ", "2.5"] {
        let workers = resolve_data_workers(count(3), variables(&[(WORKER_THREADS_ENV, bad)]), 8);
        assert_eq!(workers.count, 3, "{bad:?}");
        assert_eq!(workers.from, WorkersFrom::Setting, "{bad:?}");
        assert_eq!(workers.notes.len(), 1, "{bad:?}");
        assert!(workers.notes[0].starts_with(WORKER_THREADS_ENV), "{bad:?}");
        assert!(
            bad.trim().is_empty() || !workers.notes[0].contains(bad),
            "{bad:?} echoed"
        );
    }
}

/// A positive integer the scheduler cannot run is held to its ceiling, as 1.5.5 held every source
/// to its ceiling.
#[test]
fn every_source_is_held_to_the_scheduler_ceiling() {
    let over = MAX_WORKER_THREADS + 1;
    assert_eq!(
        resolve_data_workers(count(over), no_variable, 8).count,
        MAX_WORKER_THREADS
    );
    assert_eq!(
        resolve_data_workers(None, no_variable, over).count,
        MAX_WORKER_THREADS
    );
}

/// `0`, a negative number and a non-number are refused when the configuration is read, naming the
/// key.
#[test]
fn zero_and_a_non_number_are_refused_naming_the_key() {
    for bad in [
        "worker_threads: 0\n",
        "worker_threads: -1\n",
        "worker_threads: four\n",
        "worker_threads: 2.5\n",
        "worker_threads: true\n",
    ] {
        let error = advanced(bad).expect_err(bad);
        assert!(
            error.contains("advanced.worker_threads"),
            "{bad}: the refusal names the key: {error}"
        );
    }
}

/// The key is a setting again: it is written back as stated, and no longer named as removed.
#[test]
fn the_key_is_written_back_and_not_named_as_removed() {
    let carried = advanced("worker_threads: 2\n").expect("loads");
    assert_eq!(carried.removed().count(), 0);
    let written = busbar_contract::yaml::to_string(&carried).expect("serializes");
    assert!(written.contains("worker_threads: 2"), "{written}");
    let absent = busbar_contract::yaml::to_string(&super::AdvancedCfg::default()).expect("ok");
    assert!(!absent.contains("worker_threads"), "{absent}");
}

/// The count is read once at start: a settings patch naming the key is refused, as 1.5.5's patch
/// (which never had the key) refused it as an unknown field.
#[test]
fn a_settings_patch_naming_the_key_is_refused_as_1_5_5_refused_it() {
    let error = busbar_contract::json::parse_str::<crate::config::patch::AdvancedPatch>(
        r#"{"worker_threads": 4}"#,
    )
    .expect_err("refused");
    assert!(error.to_string().contains("worker_threads"), "{error}");
}
