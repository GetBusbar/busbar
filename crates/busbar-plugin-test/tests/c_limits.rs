// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-LIMITS (ABI-MIN3-INTERFACE §14): Instance limits (§12.22). No `plaintext` arm (rule 14).
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).
//!
//! The connect cap at the dial (`connect_timeout_ms`) runs in busbar-core-connector over a scripted `NeedIo`:
//! `busbar_core_connector::need::need_host::connect_timeout_ms_at_the_dial` (the dial's budget is the least of the class default, the
//! cap and the chain's deadline; a black-holed dial ends TIMEOUT at the cap). a store plugin's black-holed dial is
//! its repo's P arm.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_kernel::port_call::PortGate;
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::{CallStack, InstanceLimits};
use busbar_ports::{CallCx, PortError};
use tokio::sync::Notify;

fn cx(within: Duration) -> CallCx {
    CallCx {
        deadline: Instant::now() + within,
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

fn limits(timeout_ms: u32, max_inflight: u32) -> InstanceLimits {
    InstanceLimits {
        timeout_ms,
        max_inflight,
        ..InstanceLimits::default()
    }
}

/// `timeout_ms` and `max_inflight` at the port call sites (§12.22): the call is cut at min(caller deadline,
/// start + timeout_ms) and the port is handed that capped deadline; the call past the cap waits for a permit,
/// spends its own deadline waiting and answers `Deadline` without reaching the port; the held call finishes and
/// frees its permit.
#[tokio::test]
async fn timeout_ms_and_max_inflight_at_port_call_sites() {
    let gate = PortGate::new(limits(50, 0));
    let started = Instant::now();
    let seen = Arc::new(Mutex::new(None));
    let seen_in = Arc::clone(&seen);
    let out: Result<(), PortError> = gate
        .call(cx(Duration::from_secs(60)), |cx| async move {
            *seen_in.lock().expect("lock") = Some(cx.deadline);
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        })
        .await;
    assert_eq!(out, Err(PortError::Call(CallError::Deadline)));
    assert!(started.elapsed() < Duration::from_secs(10));
    let given = seen.lock().expect("lock").expect("the port ran");
    assert!(
        given >= started + Duration::from_millis(50),
        "configured cap was shortened"
    );
    assert!(given <= started + Duration::from_millis(100));

    let gate = Arc::new(PortGate::new(limits(5_000, 1)));
    let release = Arc::new(Notify::new());
    let (held_gate, held_release) = (Arc::clone(&gate), Arc::clone(&release));
    let first = tokio::spawn(async move {
        let out: Result<u8, PortError> = held_gate
            .call(cx(Duration::from_secs(30)), |_cx| async move {
                held_release.notified().await;
                Ok(1)
            })
            .await;
        out
    });
    for _ in 0..400 {
        if gate.in_flight() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(gate.in_flight(), 1);
    let ran = Arc::new(Mutex::new(false));
    let ran_in = Arc::clone(&ran);
    let second: Result<u8, PortError> = gate
        .call(cx(Duration::from_millis(100)), |_cx| async move {
            *ran_in.lock().expect("lock") = true;
            Ok(2)
        })
        .await;
    assert_eq!(second, Err(PortError::Call(CallError::Deadline)));
    assert!(
        !*ran.lock().expect("lock"),
        "the refused call never reached the port"
    );
    release.notify_one();
    assert_eq!(first.await.expect("join"), Ok(1));
    assert_eq!(gate.in_flight(), 0);
}
