// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The data-plane worker count is `data_workers_for(launch, advanced.worker_threads, fallback)`:
//! with no launch variable, the stated count, else `data_workers()`, the cores this process may
//! use (PM-DECIDES-1124 item 13; the variables' order: root::retired_env tests).

use super::sections::{data_workers, data_workers_for, MAX_WORKER_THREADS};

fn advanced(yaml: &str) -> Result<super::AdvancedCfg, String> {
    busbar_contract::yaml::from_str(yaml).map_err(|e| e.to_string())
}

/// The count is what the operating system says this process may use (its affinity and, on Linux,
/// the container's CPU quota).
#[test]
fn the_data_worker_count_is_the_cores_this_process_may_use() {
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    assert_eq!(data_workers(), available.min(MAX_WORKER_THREADS));
    assert!(data_workers() >= 1);
}

/// PM-DECIDES-1124 item 13: a stated count is the count the engine starts, as 1.5.5 ran it (also
/// above the core count); unset, one worker per core this process may use.
#[test]
fn the_stated_count_is_the_count_and_unset_is_one_per_core() {
    for (yaml, expected) in [
        ("worker_threads: 2\n", 2),
        ("worker_threads: 1\n", 1),
        ("worker_threads: 3\n", 3),
        ("worker_threads: 128\n", 128),
        ("usage_flush_interval_ms: 100\n", data_workers()),
        ("worker_threads: null\n", data_workers()),
    ] {
        let carried = advanced(yaml).expect("the key loads");
        assert_eq!(
            data_workers_for(None, carried.worker_threads, None),
            expected,
            "{yaml}: the data-plane worker count"
        );
    }
}

/// Never more than the cap (128, as 1.5.5).
#[test]
fn the_default_count_is_held_to_the_cap() {
    assert!(data_workers() <= MAX_WORKER_THREADS);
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

/// A count above the cap is NOT refused when the configuration is read (a 1.5.5 configuration that
/// stated 256 booted and ran 128): it loads as stated and runs as the cap, said once at boot
/// (`worker_count_held`). Before DT1-WORKER-CAP this refused above 65,535 naming "1 to 65535".
#[test]
fn a_count_above_the_cap_loads_and_is_reported_as_held() {
    use super::sections::{worker_count_held, WorkerSource};
    let n = |v: usize| std::num::NonZeroUsize::new(v);
    for stated in ["129", "65536", "18446744073709551615"] {
        let carried = advanced(&format!("worker_threads: {stated}\n")).expect("loads");
        let value = carried.worker_threads.expect("stated").get();
        assert_eq!(data_workers_for(None, carried.worker_threads, None), 128);
        assert_eq!(
            worker_count_held(None, carried.worker_threads, None),
            Some((WorkerSource::Key, value))
        );
    }
    assert_eq!(
        worker_count_held(None, n(128), None),
        None,
        "128 is not held"
    );
    assert_eq!(worker_count_held(None, None, None), None);
    assert_eq!(
        worker_count_held(n(200), n(300), n(400)),
        Some((WorkerSource::Launch, 200)),
        "the source that decides is the one said"
    );
    assert_eq!(
        worker_count_held(n(2), n(300), None),
        None,
        "a source that does not decide is not said"
    );
    assert_eq!(
        worker_count_held(None, None, n(400)),
        Some((WorkerSource::Fallback, 400))
    );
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
    // The `busbar_contract::json` facade names an unknown key and its path in its refusal
    // (RULING NO-SERDE-JSON-LEFTOVERS (b)).
    let error = busbar_contract::json::parse_str::<crate::config::patch::AdvancedPatch>(
        r#"{"worker_threads": 4}"#,
    )
    .expect_err("refused");
    assert!(
        error
            .to_string()
            .starts_with("worker_threads: unknown field `worker_threads`, expected "),
        "{error}"
    );
}

/// DT1-WORKER-CAP: one cap for every source, as 1.5.5 and the August tree held it (128). A count
/// stated above it by the key, `BUSBAR_WORKER_THREADS` or `TOKIO_WORKER_THREADS` runs 128; 128 runs
/// 128; the key is not refused above it (a 1.5.5 configuration that stated 256 must still boot).
#[test]
fn a_stated_count_above_128_runs_128_from_every_source() {
    let n = |v: usize| std::num::NonZeroUsize::new(v);
    for stated in [129, 200, 10_000, 65_535] {
        let key = advanced(&format!("worker_threads: {stated}\n"))
            .unwrap_or_else(|e| panic!("the key {stated} loads, it is held at run time: {e}"));
        assert_eq!(
            key.worker_threads,
            n(stated),
            "the key keeps what was stated"
        );
        assert_eq!(
            data_workers_for(n(stated), None, None),
            128,
            "launch variable {stated}"
        );
        assert_eq!(
            data_workers_for(None, key.worker_threads, None),
            128,
            "key {stated}"
        );
        assert_eq!(
            data_workers_for(None, None, n(stated)),
            128,
            "fallback variable {stated}"
        );
    }
    assert_eq!(data_workers_for(n(128), None, None), 128);
    assert_eq!(data_workers_for(None, n(128), None), 128);
    assert_eq!(data_workers_for(None, None, n(128)), 128);
    assert_eq!(
        data_workers_for(n(127), None, None),
        127,
        "below the cap is run as stated"
    );
}

/// The first CPU this process may run on, from `/proc/self/status` (`Cpus_allowed_list`, e.g.
/// `0-3,8`): a container's cpuset need not include CPU 0.
#[cfg(target_os = "linux")]
fn first_allowed_cpu() -> String {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .expect("the process states its allowed CPUs")
        .trim();
    list.split([',', '-'])
        .next()
        .expect("at least one allowed CPU")
        .to_owned()
}

/// PROM-0ee0e4c0c53ef0f2 ("The default for advanced.worker_threads is one per CPU core the process
/// may use (its CPU affinity and, on Linux, its container CPU limit)"), the affinity clause, on every
/// Linux run: this test re-runs itself pinned to one CPU (`taskset -c <cpu>`, util-linux), and the
/// pinned process's default worker count is exactly 1, whatever the machine's core count.
#[cfg(target_os = "linux")]
#[test]
fn a_process_pinned_to_one_cpu_defaults_to_one_data_worker() {
    const TEST: &str =
        "config::worker_threads_tests::a_process_pinned_to_one_cpu_defaults_to_one_data_worker";
    const CHILD: &str = "BUSBAR_WORKER_AFFINITY_CHILD";
    const WITNESS: &str = "pinned to one cpu: one data worker";
    if std::env::var(CHILD).as_deref() == Ok(TEST) {
        assert_eq!(
            data_workers(),
            1,
            "a process pinned to one CPU runs one data worker"
        );
        assert_eq!(data_workers_for(None, None, None), 1);
        println!("{WITNESS}");
        return;
    }
    let cpu = first_allowed_cpu();
    let output = std::process::Command::new("taskset")
        .args(["-c", cpu.as_str()])
        .arg(std::env::current_exe().expect("the test executable"))
        .args(["--exact", TEST, "--nocapture"])
        .env(CHILD, TEST)
        .output()
        .expect("taskset (util-linux) starts the pinned child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(WITNESS),
        "the pinned child: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// This process's cgroup CPU limit in whole cores (cgroup v2 `cpu.max`, else v1
/// `cpu.cfs_quota_us`/`cpu.cfs_period_us`), `None` when no limit is set or none can be read.
#[cfg(target_os = "linux")]
fn cgroup_cpu_limit() -> Option<usize> {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in cgroups.lines() {
        let mut parts = line.splitn(3, ':');
        let (_, controllers, path) = (parts.next()?, parts.next()?, parts.next()?);
        let path = path.trim_start_matches('/');
        if controllers.is_empty() {
            let max = std::fs::read_to_string(format!("/sys/fs/cgroup/{path}/cpu.max"))
                .or_else(|_| std::fs::read_to_string("/sys/fs/cgroup/cpu.max"))
                .ok()?;
            let mut fields = max.split_whitespace();
            let (quota, period) = (fields.next()?, fields.next()?);
            if quota == "max" {
                return None;
            }
            let (quota, period) = (quota.parse::<u64>().ok()?, period.parse::<u64>().ok()?);
            return usize::try_from((quota / period.max(1)).max(1)).ok();
        }
        if controllers.split(',').any(|c| c == "cpu") {
            let read = |file: &str| {
                std::fs::read_to_string(format!("/sys/fs/cgroup/cpu,cpuacct/{path}/{file}"))
                    .or_else(|_| {
                        std::fs::read_to_string(format!("/sys/fs/cgroup/cpu/{path}/{file}"))
                    })
                    .or_else(|_| std::fs::read_to_string(format!("/sys/fs/cgroup/cpu/{file}")))
                    .ok()
            };
            let quota = read("cpu.cfs_quota_us")?.trim().parse::<i64>().ok()?;
            let period = read("cpu.cfs_period_us")?.trim().parse::<i64>().ok()?;
            if quota <= 0 || period <= 0 {
                return None;
            }
            return usize::try_from((quota / period).max(1)).ok();
        }
    }
    None
}

/// PROM-0ee0e4c0c53ef0f2, the container CPU limit clause, HONESTLY conditional: where this runner
/// gives the process a cgroup CPU limit of N cores, the default worker count is at most N (and at
/// least 1), and the run prints `LIM-WORKERS-CGROUP-EXERCISED limit=<N> workers=<W>`. Where no limit
/// is visible the clause was not exercised: the run prints `LIM-WORKERS-CGROUP-SKIPPED` with the
/// reason and asserts nothing about it, so a binding credits the clause only from a run whose
/// output carries the EXERCISED marker.
#[cfg(target_os = "linux")]
#[test]
fn a_container_cpu_limit_bounds_the_default_worker_count_where_the_runner_sets_one() {
    match cgroup_cpu_limit() {
        Some(limit) => {
            let workers = data_workers();
            println!("LIM-WORKERS-CGROUP-EXERCISED limit={limit} workers={workers}");
            assert!(
                (1..=limit.min(MAX_WORKER_THREADS)).contains(&workers),
                "a container CPU limit of {limit} core(s) bounds the default worker count: {workers}"
            );
        }
        None => println!(
            "LIM-WORKERS-CGROUP-SKIPPED: this runner sets no cgroup CPU limit the process can read; \
             the container-limit clause was not exercised here"
        ),
    }
}
