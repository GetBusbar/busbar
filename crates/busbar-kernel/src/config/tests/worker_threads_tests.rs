// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `advanced.worker_threads` is read and kept but sizes nothing (UD-33): the engine runs one data
//! worker per core this process may use, whatever the key or a launch variable says.

use std::num::NonZeroUsize;

use super::sections::{data_workers, MAX_WORKER_THREADS};

fn advanced(yaml: &str) -> Result<super::AdvancedCfg, String> {
    busbar_contract::yaml::from_str(yaml).map_err(|e| e.to_string())
}

/// With no setting and no variable, the count is what the operating system says this process may
/// use (its affinity and, on Linux, the container's CPU quota).
#[test]
fn the_data_worker_count_is_the_cores_this_process_may_use() {
    let available = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    assert_eq!(data_workers(), available.min(MAX_WORKER_THREADS));
    assert!(data_workers() >= 1);
}

/// A configuration stating 3 still loads and carries the key; the count stays the cores.
#[test]
fn a_configuration_stating_3_loads_and_sizes_nothing() {
    let carried = advanced("worker_threads: 3\n").expect("the key loads");
    assert_eq!(carried.worker_threads, NonZeroUsize::new(3));
    let available = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    assert_eq!(data_workers(), available.min(MAX_WORKER_THREADS));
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
