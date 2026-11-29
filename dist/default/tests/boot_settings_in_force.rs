// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a node reads once at boot or puts in force process-wide, on the real binary: the data workers of an
//! edited configuration after a restart, the console log filter, and a stop signal sent twice.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;
use crate::e2e_support;

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::json::json;
use e2e_support::{closed_port, Deployment, Node};

/// The longest a stopped node with nothing in flight may take to exit.
const STOPPED: Duration = Duration::from_secs(20);

fn deployment(tag: &str) -> Deployment {
    Deployment::new(tag)
        .provider(
            "mock",
            "openai",
            &format!("http://127.0.0.1:{}", closed_port()),
        )
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             e2e:\n    members:\n      - { model: test-model }\n",
        )
}

/// The node's `config.yaml` with `from` replaced by `to`.
fn edited(node: &Node, from: &str, to: &str) -> String {
    let config = std::fs::read_to_string(node.config_path()).expect("read config.yaml");
    assert!(
        config.contains(from),
        "the document states {from}: {config}"
    );
    config.replace(from, to)
}

/// docs/configuration.md `advanced.worker_threads`: a document change takes effect at the next restart.
#[test]
fn an_edited_worker_count_is_the_one_the_next_start_runs() {
    let mut node = deployment("applied-workers")
        .durable_store()
        .section("log: debug\nadvanced:\n  worker_threads: 2\n")
        .boot();
    assert!(node.log().contains("runtimes=2"), "the file's count");
    let patch = json!({ "document_patch": { "set": { "/advanced/worker_threads": 3 } } });
    let edited = node.operator("PUT", "/api/v1/admin/config/settings", Some(&patch));
    assert_eq!(edited.status, 200, "{}", edited.text());
    assert!(
        edited.text().contains("advanced.worker_threads"),
        "the change is reported as pending a restart: {}",
        edited.text()
    );
    node.terminate();
    assert!(node.exited_within(STOPPED).is_some(), "the node stopped");
    node.reboot();
    assert!(
        node.log().contains("runtimes=3"),
        "the restarted node runs the edited count"
    );
}

/// docs/configuration.md, `export`: every boot and apply names an instance it skips, one that only the overlay holds too.
#[test]
fn an_exporter_the_overlay_accepts_as_absent_is_named_at_its_apply_and_at_the_next_start() {
    let mut node = deployment("overlay-exporter").durable_store().boot();
    let absent = json!({
        "module": "otlp",
        "uninstalled": { "accept": "skip", "reason": "installed later" }
    });
    let patch = json!({ "document_patch": { "set": { "/export/absent": absent } } });
    let edited = node.operator("PUT", "/api/v1/admin/config/settings", Some(&patch));
    assert_eq!(edited.status, 200, "{}", edited.text());
    let skipped = "export.absent: no installed export plugin answers to `otlp`";
    let named = |node: &Node| node.log().matches(skipped).count();
    assert_eq!(named(&node), 1, "the apply:\n{}", node.log());
    node.terminate();
    assert!(node.exited_within(STOPPED).is_some(), "the node stopped");
    node.reboot();
    assert_eq!(named(&node), 2, "the next start:\n{}", node.log());
}

/// docs/observability.md: a reload that changes `log:` takes effect at once.
#[test]
fn a_reloaded_log_filter_is_in_force_at_once() {
    let mut node = deployment("reloaded-log").section("log: info\n").boot();
    let config = edited(&node, "log: info", "log: error");
    std::fs::write(node.config_path(), config).expect("rewrite config.yaml");
    let reloaded = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert_eq!(reloaded.status, 200, "{}", reloaded.text());
    node.terminate();
    assert!(node.exited_within(STOPPED).is_some(), "the node stopped");
    let log = node.log();
    assert!(
        log.contains("busbar listening") && !log.contains("shutdown signal received"),
        "INFO lines stop at the reload:\n{log}"
    );
}

/// docs/operations.md: a second signal skips `shutdown.deregister_delay`.
#[test]
fn a_second_signal_cuts_the_deregistration_delay() {
    let mut node = deployment("second-signal")
        .section("shutdown:\n  deregister_delay: 120s\n")
        .boot();
    node.terminate();
    let deadline = Instant::now() + STOPPED;
    while !node.log().contains("shutdown signal received") {
        assert!(Instant::now() < deadline, "the first signal was not taken");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        node.exited_within(Duration::from_secs(2)).is_none(),
        "one signal waits the delay out"
    );
    node.terminate();
    let status = node
        .exited_within(STOPPED)
        .expect("the second signal ends the wait");
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// A 1.6 document for a node started by hand, in a fresh directory: its path, and the data port.
fn by_hand(tag: &str) -> (std::path::PathBuf, u16) {
    let dir = std::env::temp_dir().join(format!("busbar-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the node's directory");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\n\
             store: {{module: memory}}\nadmin_require_mtls: false\n\
             auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{allowed_pools: [\"*\"]}}\n\
             providers: {{}}\n"
        ),
    )
    .expect("write config.yaml");
    (dir, data)
}

fn command(dir: &std::path::Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

/// SIGTERM, then the exit status within [`STOPPED`].
fn stopped(node: &mut common::boot::Reap) -> std::process::ExitStatus {
    let sent = Command::new("kill")
        .args(["-TERM", &node.id().to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success(), "SIGTERM was delivered");
    let deadline = Instant::now() + STOPPED;
    loop {
        if let Some(status) = node.try_wait().expect("try_wait") {
            return status;
        }
        assert!(Instant::now() < deadline, "the node did not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// docs/observability.md: `--log 1` is `error`, so a clean run writes no INFO and no WARN line. The open-relay
/// notice is written whatever the filter says.
#[test]
fn the_log_flag_filters_every_line() {
    let (dir, data) = by_hand("log-flag-error");
    let log = dir.join("stderr.log");
    let stderr = std::fs::File::create(&log).expect("the node's log");
    let mut child = command(&dir);
    child.args(["--log", "1"]).stderr(stderr);
    let mut node = common::boot::Reap(child.spawn().expect("spawn busbar"));
    let deadline = Instant::now() + Duration::from_secs(30);
    while !common::boot::healthz_answers(data) {
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = stopped(&mut node);
    let said = std::fs::read_to_string(&log).expect("the node's log");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(status.code(), Some(0), "{said}");
    assert!(said.contains("BUSBAR-8014"), "{said}");
    assert!(
        !said.contains("Z  INFO ") && !said.contains("Z  WARN "),
        "no stamped INFO or WARN line passes the filter:\n{said}"
    );
}

/// `busbar 2>&1 | tee log`: with the reader of stderr gone, the shutdown still drains and exits 0.
#[test]
fn a_closed_stderr_does_not_stop_the_shutdown() {
    let (dir, _) = by_hand("closed-stderr");
    let mut child = command(&dir);
    child.stderr(Stdio::piped());
    let mut node = common::boot::Reap(child.spawn().expect("spawn busbar"));
    let mut lines = BufReader::new(node.stderr.take().expect("stderr is piped")).lines();
    let listening = lines
        .by_ref()
        .map_while(Result::ok)
        .filter(|line| line.contains("busbar listening listen="))
        .take(2)
        .count();
    assert_eq!(listening, 2, "both listeners came up");
    drop(lines);
    let status = stopped(&mut node);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(status.code(), Some(0), "{status:?}");
}
