// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WIN-RESTART-ORPHAN: `child_job::run_tied`, the Windows stand-in for exec (the migrate-on-boot
//! restart), ties its child to the calling process with a kill-on-close Job. A helper process runs
//! a long-lived child through it; the child binds a port; the helper is killed hard
//! (TerminateProcess, as a supervisor stopping its PID or Task Manager does); the child must be
//! gone, its port free, within 10 s. Under nextest the helper already sits in nextest's own Job, so
//! this also covers the nested-Job case. The helper and the child are this test binary again,
//! chosen by an environment variable.
#![cfg(windows)]

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use busbar_core_connector::child_job;

/// Which part this run of the test binary plays (`helper`, `child`); unset: the tests themselves.
const ROLE: &str = "BUSBAR_RUN_TIED_ROLE";
/// Where the child reports the port it holds.
const REPORT: &str = "BUSBAR_RUN_TIED_REPORT";

/// This test binary, running only [`run_tied_role`] as `role`.
fn this_binary_as(role: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("the test binary's path"));
    command
        .args([
            "--exact",
            "run_tied_role",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role);
    command
}

/// Not a check of its own: the helper and the child of the tie test run as this test. Without
/// the role variable it does nothing.
#[test]
fn run_tied_role() {
    match std::env::var(ROLE).as_deref() {
        Ok("helper") => {
            let status =
                child_job::run_tied(&mut this_binary_as("child")).expect("run_tied starts");
            panic!("the tied child ended on its own while the helper waited ({status:?})");
        }
        Ok("child") => {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("the child binds a port");
            let port = listener.local_addr().expect("its address").port();
            let report = PathBuf::from(std::env::var_os(REPORT).expect("the report path"));
            let staged = report.with_extension("staged");
            std::fs::write(&staged, port.to_string()).expect("write the report");
            std::fs::rename(&staged, &report).expect("publish the report");
            std::thread::sleep(Duration::from_secs(120));
            drop(listener);
        }
        _ => {}
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_tied_child_dies_with_its_killed_parent() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time since epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("busbar-run-tied-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&dir).expect("fresh scratch directory");
    let dir = Scratch(dir);
    let report = dir.0.join("port");
    let mut helper = Reap(
        this_binary_as("helper")
            .env(REPORT, &report)
            .spawn()
            .expect("spawn the helper"),
    );

    let started = Instant::now();
    let port = loop {
        if let Some(port) = std::fs::read_to_string(&report)
            .ok()
            .and_then(|text| text.trim().parse::<u16>().ok())
        {
            break port;
        }
        if let Some(status) = helper.0.try_wait().expect("poll the helper") {
            panic!("the helper ended before its child reported ({status:?})");
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the tied child never reported its port"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        TcpListener::bind(("127.0.0.1", port)).is_err(),
        "the tied child does not hold port {port}"
    );

    helper.0.kill().expect("TerminateProcess the helper");
    helper.0.wait().expect("reap the terminated helper");

    let killed = Instant::now();
    while TcpListener::bind(("127.0.0.1", port)).is_err() {
        assert!(
            killed.elapsed() < Duration::from_secs(10),
            "the tied child outlived its killed parent: port {port} is still bound 10 s later"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn run_tied_returns_the_childs_exit_status() {
    let status =
        child_job::run_tied(Command::new("cmd").args(["/C", "exit 7"])).expect("run_tied runs cmd");
    assert_eq!(status.code(), Some(7));
}
