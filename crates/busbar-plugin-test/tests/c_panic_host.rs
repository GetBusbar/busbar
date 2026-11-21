// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PANIC-HOST (ABI-MIN3-INTERFACE §14 rounds 20, 24). A panicking sink installed by `set_log_sink`, through
//! the real path with no injection, is W1-H0's (merged). The injection arms run inside real entries of a fixture
//! (busbar-plugin-abi's dev-only `conformance` feature) and run here through `entry::guard`, with a SIGABRT
//! control for the uncontained case; the audit row and metric are the registry
//! watchdog's (W1-L2); the round-24 arm goes through the ports and `RefusalMap` (W1-K8D).
//!
//! WBS rule 10: each ignored arm waits for the task that lands the last piece it needs; that task writes the
//! arm's body and un-ignores it in its own MR (red first, then green). Arms of tasks merged before W1-T1 run now.

use std::sync::atomic::Ordering::Relaxed;

use busbar_plugin_abi::host::level;
use busbar_plugin_abi::host_side::host_vt::{set_log_sink, vt, HOST_FAULTS};

/// `HOST_FAULTS[HOST_PANIC]` (§10.7).
const HOST_PANIC: usize = 1;

fn panicking_sink(slot: Option<u32>, level: u32, error: u32, msg: &str) {
    panic!("C-PANIC-HOST: the sink panics on {slot:?} {level} {error} {msg}");
}

/// Names the one test a child process of this binary runs (the child runs `arm` itself).
const OWN_PROCESS: &str = "BUSBAR_C_PANIC_HOST_OWN_PROCESS";

/// Runs `arm` in a fresh process of this test binary that runs only the test `name`: the log sink is the
/// process's one (first install wins), so another test's sink must not stand in front of this one. The parent
/// passes only when that child ran exactly this one test and it passed.
fn own_process(name: &str, arm: impl FnOnce()) {
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| child == name) {
        arm();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, name)
        .output()
        .expect("run this test in its own process");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{name} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}

#[test]
fn a_panicking_log_sink_is_contained_and_counted_once() {
    own_process(
        "c_panic_host::a_panicking_log_sink_is_contained_and_counted_once",
        || {
            set_log_sink(panicking_sink);
            let before = HOST_FAULTS[HOST_PANIC].load(Relaxed);
            vt::log(level::WARN, 0, "contained");
            assert_eq!(HOST_FAULTS[HOST_PANIC].load(Relaxed), before + 1);
        },
    );
}

/// Every raw `Host` entry, run inside a real entry of `entry::guard` with the conformance injection armed: the
/// body panics, `contain` catches it exactly once (counted on this thread) and the entry answers its fallback
/// (§10.7: `now`/`mono`/`log_level` 0, `random`/`crypto` an empty RNG, `deployment` all zero, `grow` false,
/// `log` nothing), and nothing unwinds into the caller.
#[test]
fn every_host_fn_panicking_inside_a_real_entry_answers_its_fallback() {
    use busbar_ffi::{Bytes, CryptoReq, RawOut, Str};
    use busbar_plugin_abi::host::{alg, crypto_status};
    use busbar_plugin_abi::host_side::entry;
    use busbar_plugin_abi::host_side::host_vt::{conformance, HOST};
    use busbar_plugin_abi::host_side::pool::Pool;

    let fns = HOST.fns();
    let mut out = Pool::global().acquire(4096);
    let faults_before = HOST_FAULTS[HOST_PANIC].load(Relaxed);
    let (answers, caught) = entry::guard(0x00C0_FFEE, 1, &mut out, |_| {
        let before = conformance::caught();
        let mut answers = Vec::new();
        let mut each = |name: &'static str, ok: bool| {
            answers.push((name, ok, conformance::caught() - before));
        };

        conformance::arm_panic();
        each("now", HOST.scoped(|c| (fns.now.expect("now"))(c)) == 0);
        conformance::arm_panic();
        each("mono", HOST.scoped(|c| (fns.mono.expect("mono"))(c)) == 0);
        conformance::arm_panic();
        let random = HOST.scoped(|c| (fns.random.expect("random"))(c, 32).status);
        each("random", random == crypto_status::RNG);
        conformance::arm_panic();
        let req = CryptoReq {
            alg: alg::SHA256,
            key_form: 0,
            param: 0,
            key: Bytes::EMPTY,
            data: Bytes::new(b"abc"),
            aux: Bytes::EMPTY,
            aad: Bytes::EMPTY,
        };
        let crypto = HOST.scoped(|c| (fns.crypto.expect("crypto"))(c, &req).status);
        each("crypto", crypto == crypto_status::RNG);
        conformance::arm_panic();
        HOST.scoped(|c| (fns.log.expect("log"))(c, level::WARN, 0, Str::new("contained")));
        each("log", true);
        conformance::arm_panic();
        each(
            "log_level",
            HOST.scoped(|c| (fns.log_level.expect("log_level"))(c)) == 0,
        );
        conformance::arm_panic();
        let mut buf = [0u8; 64];
        let mut raw = RawOut::over(&mut buf);
        each(
            "grow",
            !HOST.scoped(|c| (fns.grow.expect("grow"))(c, &mut raw, 16)),
        );
        conformance::arm_panic();
        each(
            "deployment",
            HOST.scoped(|c| (fns.deployment.expect("deployment"))(c).0) == [0; 16],
        );
        (answers, conformance::caught() - before)
    })
    .expect("the entry ran");

    for (index, (name, fallback, caught_so_far)) in answers.iter().enumerate() {
        assert!(fallback, "{name} answers its fallback after a panic");
        assert_eq!(
            *caught_so_far,
            index as u64 + 1,
            "{name}: its panic was caught once, inside the host"
        );
    }
    assert_eq!(answers.len(), 8, "every host fn but `service` was driven");
    assert_eq!(caught, 8);
    assert!(HOST_FAULTS[HOST_PANIC].load(Relaxed) >= faults_before + 8);
}

/// The control for the arm above: the same injected panic with no `contain` around it, unwinding out of an
/// `extern "C"` host entry, kills the process with SIGABRT. The child runs only that call; the parent passes only
/// when the child died of signal 6, so containment that silently stopped working cannot make the arm above
/// pass against a control that also survives.
#[test]
fn the_uncontained_control_dies_with_sigabrt() {
    use std::os::unix::process::ExitStatusExt;
    const NAME: &str = "c_panic_host::the_uncontained_control_dies_with_sigabrt";
    const SIGABRT: i32 = 6;
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| child == NAME) {
        use busbar_plugin_abi::host_side::host_vt::conformance;
        conformance::arm_panic();
        busbar_plugin_abi::host_side::host_vt::vt::now();
        unreachable!("an uncontained host panic must abort the process");
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, NAME)
        .output()
        .expect("run the control in its own process");
    assert_eq!(
        out.status.signal(),
        Some(SIGABRT),
        "the uncontained control died of {:?}\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "blocked: the host_callback_panic audit row and metric are the registry watchdog (W1-L2), absent from this crate's reachable surface"]
fn one_host_callback_panic_row_and_metric_within_a_tick() {
    todo!("owner: W1-L2 (C-PANIC-HOST)")
}

#[test]
#[ignore = "owner: W1-K8D; blocked (re-checked on dev 2026-11-16): needs an auth fixture's verify through the MIN-3 auth port (plugin-loader adapters/auth.rs chain_req is todo!(), OUTSTANDING row 1) with busbar-plugin-abi's conformance crypto injection armed (no such dev edge here), and a store fixture through the store adapter (adapters/store.rs request todo!()); RefusalMap::from_port's 502 then runs beside the kernel's refusal map"]
fn a_crypto_panic_reaches_the_port_as_failed_unavailable() {
    todo!("owner: W1-K8D (C-PANIC-HOST)")
}
