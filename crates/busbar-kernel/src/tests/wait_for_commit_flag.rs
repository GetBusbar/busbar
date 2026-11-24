// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `advanced.wait_for_commit` is a field of the generation a request was admitted under: reading
//! it is a field load and a branch, no lock, no lookup, no clone (owner: "make the flag check
//! itself ns").

use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use crate::state::{App, AppHandle, InvocationId};

fn generation(wait_for_commit: Option<bool>) -> Arc<App> {
    let base = crate::inbound::native::tests::app();
    let mut next = (*base).clone();
    next.limits = wait_for_commit.map(|wait_for_commit| crate::config::LimitsResolved {
        wait_for_commit,
        ..Default::default()
    });
    Arc::new(next)
}

#[test]
fn the_flag_is_the_generations_and_off_without_resolved_limits() {
    assert!(!generation(None).wait_for_commit());
    assert!(!generation(Some(false)).wait_for_commit());
    assert!(generation(Some(true)).wait_for_commit());
}

#[tokio::test]
async fn an_admitted_request_keeps_its_generations_flag_when_the_next_one_differs() {
    const CHILD: &str = "BUSBAR_WAIT_FOR_COMMIT_FIXTURE_CHILD";
    const WITNESS: &str = "wait-for-commit generation fixture completed";
    if std::env::var_os(CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the publication fixture in its own process");
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(WITNESS),
            "publication fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let live = AppHandle::new(generation(Some(false)));
    let prior = live.load();
    let admit = |app: &Arc<App>, id| {
        let invocation = InvocationId::from_request_id(std::num::NonZeroU64::new(id).unwrap());
        live.admit_current(app, invocation, |_| Ok::<(), std::convert::Infallible>(()))
            .expect("admit against the serving generation")
    };
    let admitted = admit(&prior, 1);
    assert!(!admitted.generation().wait_for_commit());

    let mut next = (*prior).clone();
    next.limits
        .as_mut()
        .expect("resolved limits")
        .wait_for_commit = true;
    live.swap(Arc::new(next)).await;

    let after = live.load();
    let later = admit(&after, 2);
    assert!(later.generation().wait_for_commit());
    assert!(
        !admitted.generation().wait_for_commit(),
        "a request never sees the flag flip mid-flight"
    );
    println!("{WITNESS}");
}

/// Prints nanoseconds per check for the flag and for a plain `bool` branch. Asserts only that the
/// flag check is not slower than a plain branch by more than an order of magnitude, so a loaded
/// build machine does not fail it; the printed figures are the measurement.
#[test]
fn the_flag_check_costs_what_a_plain_branch_costs() {
    const N: u32 = 20_000_000;
    let app = generation(Some(true));
    let plain = Box::new(true);
    let mut taken = 0u64;
    let started = Instant::now();
    for _ in 0..N {
        if black_box(&*app).wait_for_commit() {
            taken += 1;
        }
    }
    let flag = started.elapsed();
    let started = Instant::now();
    for _ in 0..N {
        if *black_box(&*plain) {
            taken += 1;
        }
    }
    let branch = started.elapsed();
    assert_eq!(taken, 2 * u64::from(N));
    let per = |d: std::time::Duration| d.as_secs_f64() * 1e9 / f64::from(N);
    println!(
        "MEASURE wait_for_commit flag {:.3} ns/check, plain bool branch {:.3} ns/check",
        per(flag),
        per(branch)
    );
    assert!(per(flag) < per(branch) * 10.0 + 1.0);
}
