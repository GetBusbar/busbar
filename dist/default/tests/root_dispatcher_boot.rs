// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(target_os = "linux")]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "root-dispatcher-boot-admin-token";

fn fixture_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-root-dispatcher-boot-{}-{}",
        std::process::id(),
        {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            format!(
                "{}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
                line!(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        }
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_configs(dir: &Path, data_port: u16, admin_port: u16, workers: Option<usize>) {
    std::fs::write(
        dir.join("providers.yaml"),
        include_str!("fixtures/mock_provider.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"listen: "127.0.0.1:{data_port}"
admin_listen: "127.0.0.1:{admin_port}"
store: {{module: memory}}
admin_require_mtls: false
advanced:
  worker_threads: {worker_count}
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [anonymous]
  admin_auth:
    - admin-tokens
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
models:
  test-model:
    provider: mock
"#,
            worker_count = workers.map_or_else(|| "null".to_string(), |n| n.to_string())
        ),
    )
    .unwrap();
}

fn wait_for(budget: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + budget;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn data_worker_threads(pid: u32) -> usize {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).expect("the process's threads");
    tasks
        .filter_map(Result::ok)
        .filter_map(|t| std::fs::read_to_string(t.path().join("comm")).ok())
        .filter(|name| name.trim_end().starts_with("busbar-core-"))
        .count()
}

/// Boot with `env` set and `advanced.worker_threads: workers`: the data workers, counted once the
/// count settles on `expect` (or the wait runs out), and the log.
fn boot(tag: &str, env: &[(&str, &str)], workers: Option<usize>, expect: usize) -> (usize, String) {
    let dir = fixture_dir();
    let data_port = common::boot::free_port();
    let admin_port = common::boot::free_port();
    write_configs(&dir, data_port, admin_port, workers);
    let log_path = dir.join(format!("{tag}.log"));
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut cmd = Command::new(common::boot::exe());
    cmd.env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .env_remove("BUSBAR_WORKER_THREADS")
        .env_remove("TOKIO_WORKER_THREADS");
    for (k, v) in env {
        cmd.env(k, v.replace("{dir}", &dir.display().to_string()));
    }
    let mut child = common::boot::Reap(
        cmd.stdout(log)
            .stderr(log_err)
            .spawn()
            .expect("spawn busbar"),
    );
    let log_text = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let ready = wait_for(Duration::from_secs(30), || {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("busbar exited at boot ({status:?}); log:\n{}", log_text());
        }
        log_text().contains("busbar listening")
    });
    // A data worker names itself from inside its own thread once it starts, so the listener's line
    // can print while a sibling worker is still unnamed (a loaded runner counted 3 of 4). Give the
    // count time to settle on the size the boot should start; a different size still fails the
    // caller's assert.
    let mut threads = data_worker_threads(child.id());
    if ready {
        wait_for(Duration::from_secs(10), || {
            threads = data_worker_threads(child.id());
            threads == expect
        });
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        ready,
        "busbar never logged its listener; log:\n{}",
        log_text()
    );
    let out = log_text();
    let _ = std::fs::remove_dir_all(&dir);
    (threads, out)
}

/// Every line of the boot's log that is the BUSBAR-3029 notice for the launch variable `name`.
fn notice_lines<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let banner = busbar_kernel::diagnostics::RETIRED_ENV_VAR_IGNORED
        .banner()
        .to_string();
    let notice = format!("[warn] {banner}: {name} is set; busbar 1.6 ");
    out.lines().filter(|l| l.starts_with(&notice)).collect()
}

/// One data worker per core this process may use: the count when no launch variable and no
/// `advanced.worker_threads` states one (docs/configuration.md `advanced.worker_threads`).
fn full_size() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(busbar_kernel::config::sections::MAX_WORKER_THREADS)
}

/// The count the launch variables state: never the full size, so a boot that ignores the
/// variable is told apart.
fn launch_workers() -> usize {
    if full_size() == 2 {
        4
    } else {
        2
    }
}

/// The `advanced.worker_threads` the configured boots state: never the full size nor
/// [`launch_workers`], so the source that decided is told apart. The order is 1.5.5's
/// (PM-DECIDES-1124 item 13 and pm/triage/DT-1-WORKER-THREADS.md point 1): BUSBAR_WORKER_THREADS
/// > advanced.worker_threads > TOKIO_WORKER_THREADS > one per core.
fn configured_workers() -> usize {
    if full_size() == 3 {
        5
    } else {
        3
    }
}

#[test]
fn the_binary_boots_with_the_root_dispatcher_installed() {
    let (threads, out) = boot(
        "plain",
        &[],
        Some(configured_workers()),
        configured_workers(),
    );
    assert_eq!(
        threads,
        configured_workers(),
        "the booted binary runs the root's dispatcher at the stated advanced.worker_threads"
    );
    assert!(
        !out.contains("worker-thread"),
        "no worker-count warning: {out}"
    );
}

/// TOKIO_WORKER_THREADS stands in for an unset key, below it; one that is not a positive integer is
/// not read and the cores decide. Each is said once, before the boot's own lines.
#[test]
fn the_tokio_worker_variable_sizes_the_dispatcher_only_when_the_key_is_unset() {
    let launch = launch_workers().to_string();
    for (value, key, expect, why) in [
        (
            launch.as_str(),
            None,
            launch_workers(),
            "stands in for the unset key",
        ),
        (
            launch.as_str(),
            Some(configured_workers()),
            configured_workers(),
            "the key wins over it",
        ),
        ("0", None, full_size(), "0 is not read: one per core"),
    ] {
        let (threads, out) = boot("tokio-env", &[("TOKIO_WORKER_THREADS", value)], key, expect);
        assert_eq!(threads, expect, "TOKIO_WORKER_THREADS={value}: {why}");
        let lines = notice_lines(&out, "TOKIO_WORKER_THREADS");
        assert_eq!(lines.len(), 1, "one notice for the variable: {out}");
        let at = out.find(lines[0]).unwrap();
        assert!(
            out.find("busbar listening").is_none_or(|l| at < l),
            "the notice prints before the boot's own lines: {out}"
        );
    }
}

/// BUSBAR_WORKER_THREADS wins over the key, as 1.5.5 ordered it; one that is not a positive integer
/// is not read and the next source decides. Each is said once, and the boot goes on.
#[test]
fn the_busbar_worker_variable_wins_over_the_key_and_a_bad_one_is_not_read() {
    let launch = launch_workers().to_string();
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    let cases: [(&[(&str, &str)], usize, &str); 3] = [
        (
            &[("BUSBAR_WORKER_THREADS", launch.as_str())],
            launch_workers(),
            "it wins over the key",
        ),
        (
            &[("BUSBAR_WORKER_THREADS", "0")],
            configured_workers(),
            "0 is not read: the key decides",
        ),
        (
            &[
                ("BUSBAR_WORKER_THREADS", "0"),
                ("TOKIO_WORKER_THREADS", "1"),
            ],
            configured_workers(),
            "0 is not read: the key decides, over TOKIO_WORKER_THREADS",
        ),
    ];
    for (env, expect, why) in cases {
        let (threads, out) = boot("worker-env", env, Some(configured_workers()), expect);
        assert_eq!(threads, expect, "{env:?}: {why}");
        assert_eq!(
            notice_lines(&out, "BUSBAR_WORKER_THREADS").len(),
            1,
            "one notice, and the boot goes on: {out}"
        );
    }
    let (threads, out) = boot(
        "worker-env-fallthrough",
        &[
            ("BUSBAR_WORKER_THREADS", "not-a-count"),
            ("TOKIO_WORKER_THREADS", launch.as_str()),
        ],
        None,
        launch_workers(),
    );
    assert_eq!(
        threads,
        launch_workers(),
        "a bad BUSBAR_WORKER_THREADS and no key: TOKIO_WORKER_THREADS decides"
    );
    assert!(
        !out.contains("not-a-count"),
        "never echoes the value: {out}"
    );
}

#[test]
fn every_retired_launch_variable_refuses_boot_and_never_echoes_values() {
    let canary = "retired-launch-env-value-canary";
    // Values the engine can read: the catalog beside the config, and the two upstream flags.
    let env = [
        ("BUSBAR_PROVIDERS", "{dir}/providers.yaml"),
        ("BUSBAR_WORKER_THREADS", canary),
        ("BUSBAR_UPSTREAM_HTTP1_ONLY", "1"),
        ("BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE", "0"),
    ];
    let (_, out) = boot(
        "all-retired",
        &env,
        Some(configured_workers()),
        configured_workers(),
    );
    let mut last = None;
    for (name, _) in env {
        let lines = notice_lines(&out, name);
        assert_eq!(lines.len(), 1, "one notice per variable: {out}");
        let at = out.find(lines[0]).unwrap();
        assert!(last.is_none_or(|before| before < at), "table order: {out}");
        last = Some(at);
    }
    assert!(
        !out.contains(canary),
        "environment values must never be echoed: {out}"
    );
}

/// DT1-WORKER-CAP: each source stated above 128 boots, runs 128 data workers and says so once
/// ("stated N, running 128", naming the source, never a secret); 128 itself runs 128 and says
/// nothing. The cap is 128 for every source, as 1.5.5 held it.
#[test]
fn a_count_above_128_boots_at_128_from_every_source_and_is_said_once() {
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    let cases: [(&str, &[(&str, &str)], Option<usize>); 3] = [
        ("cap-launch", &[("BUSBAR_WORKER_THREADS", "200")], None),
        ("cap-key", &[], Some(200)),
        ("cap-fallback", &[("TOKIO_WORKER_THREADS", "200")], None),
    ];
    for (tag, env, key) in cases {
        let (threads, out) = boot(tag, env, key, 128);
        assert_eq!(threads, 128, "{tag}: a stated 200 runs 128");
        let said: Vec<_> = out
            .lines()
            .filter(|l| l.contains("stated 200, running 128"))
            .collect();
        assert_eq!(said.len(), 1, "{tag}: said once: {out}");
    }
    let (threads, out) = boot("cap-exact", &[], Some(128), 128);
    assert_eq!(threads, 128, "128 runs 128");
    assert!(!out.contains(", running 128"), "128 is not held: {out}");
}
