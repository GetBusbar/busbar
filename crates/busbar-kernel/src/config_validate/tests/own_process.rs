// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test support: run one test in its own process. The operator binding is process-global and the
//! first one stands, so a test that depends on it runs with that binding as its own: it re-runs
//! itself in a fresh child of this test binary that runs only that test. Never serialised, reset
//! or relaxed, and production code gains no reset path.

/// Run `walk` in a fresh child process of this test binary that runs only the test `name` of the
/// module `module` (pass `module_path!()`).
pub(super) fn own_process(module: &str, name: &str, walk: impl FnOnce()) {
    const OWN_PROCESS: &str = "BUSBAR_OPERATOR_THIRD_PARTY_OWN_PROCESS";
    let path = module.split_once("::").map_or("", |(_, rest)| rest);
    let full = format!("{path}::{name}");
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| *child == *full) {
        walk();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", &full, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, &full)
        .output()
        .expect("run this test in its own process");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{full} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}
