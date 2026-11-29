// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYTE-CREDIT (XRAY-ROUND2 S03): a request's byte charges touch only its core's credit line,
//! never the process byte budget every core shares, and the process bound stays exact.

use super::*;

/// The front half of one request as the gateway charges it: head, decoded fields, body pieces,
/// the request snapshot, output backing. Every credit is released when its owner drops.
const CHARGES: [usize; 12] = [
    512, 256, 1024, 4096, 4096, 2048, 128, 64, 8192, 1024, 300, 700,
];
const REQUESTS: usize = 1000;

fn drive_one(budget: &Arc<ProcessAdmission>) {
    let lease = budget.try_enter(AdmissionClass::Data).unwrap();
    let credits: Vec<ByteCredit> = CHARGES
        .iter()
        .map(|&bytes| lease.try_reserve(bytes).unwrap())
        .collect();
    lease.end_flight();
    drop(credits);
}

#[test]
fn a_request_charges_its_bytes_without_touching_the_shared_process_budget() {
    let budget = ProcessAdmission::new(64);
    let before = budget.shared_rmw.load(Ordering::Relaxed);
    for _ in 0..REQUESTS {
        drive_one(&budget);
    }
    let rmw = budget.shared_rmw.load(Ordering::Relaxed) - before;
    println!("WORK-COUNT section=limits process_budget_rmw={rmw} requests={REQUESTS}");
    // Target: 0-1 shared read-modify-writes per request (1.5.5: none on bytes, 1 CAS total).
    assert!(
        rmw <= REQUESTS,
        "{rmw} shared process-budget RMW over {REQUESTS} requests (more than one per request)"
    );
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn idle_credit_on_another_core_never_refuses_what_the_process_can_hold() {
    let budget = ProcessAdmission::new(0);
    let data_limit = (BODY_BYTES - OPERATOR_BODY_BYTES) as usize;
    // Worker 0 charges and releases: its core may keep the credit idle.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::topology::set_worker_id(0);
            let lease = budget.try_enter(AdmissionClass::Data).unwrap();
            for _ in 0..64 {
                drop(lease.try_reserve(4096).unwrap());
            }
        });
    });
    assert_eq!(budget.used(), (0, 0));
    // This thread is another core: the whole Data budget is still exactly available.
    let lease = budget.try_enter(AdmissionClass::Data).unwrap();
    let all = lease.try_reserve(data_limit).unwrap();
    assert!(lease.try_reserve(1).is_err(), "never over-admits Data");
    let operator = budget.try_enter(AdmissionClass::Operator).unwrap();
    let floor = operator
        .try_reserve(OPERATOR_BODY_BYTES as usize)
        .expect("the operator floor stays whole");
    assert!(operator.try_reserve(1).is_err(), "never over-admits total");
    assert_eq!(budget.used(), (BODY_BYTES as usize, data_limit));
    drop((all, floor));
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn small_data_charges_are_refused_exactly_at_the_data_limit() {
    let budget = ProcessAdmission::new(0);
    let data_limit = (BODY_BYTES - OPERATOR_BODY_BYTES) as usize;
    let lease = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut held = Vec::new();
    let mut charged = 0;
    while charged + 1000 <= data_limit {
        held.push(lease.try_reserve(1000).unwrap());
        charged += 1000;
    }
    let rest = data_limit - charged;
    assert!(lease.try_reserve(rest + 1).is_err());
    held.push(lease.try_reserve(rest).unwrap());
    assert!(lease.try_reserve(1).is_err());
    assert_eq!(budget.used(), (data_limit, data_limit));
    drop(held);
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn concurrent_cores_never_exceed_either_ceiling_even_releasing_on_another_core() {
    // Large enough to batch per core, small enough that four cores reach the ceiling.
    let budget = ProcessAdmission::with_limits(0, 1 << 20, 1 << 18);
    let (byte_limit, data_limit) = (1usize << 20, (1usize << 20) - (1 << 18));
    let (hand_off, handed) = std::sync::mpsc::channel::<ByteCredit>();
    let released_elsewhere = std::thread::scope(|scope| {
        // Worker 5 releases credits charged on workers 0-3: its core gains credit it never drew.
        let releaser = {
            let budget = Arc::clone(&budget);
            scope.spawn(move || {
                crate::topology::set_worker_id(5);
                let mut released = 0usize;
                for credit in handed {
                    drop(credit);
                    released += 1;
                    let (total, data) = unpack(budget.bytes.load(Ordering::Relaxed));
                    assert!(total as usize <= byte_limit && data as usize <= data_limit);
                }
                released
            })
        };
        for worker in 0..4 {
            let budget = Arc::clone(&budget);
            let hand_off = hand_off.clone();
            scope.spawn(move || {
                crate::topology::set_worker_id(worker);
                let class = if worker == 3 {
                    AdmissionClass::Operator
                } else {
                    AdmissionClass::Data
                };
                let lease = budget.try_enter(class).unwrap();
                let mut held = Vec::new();
                for round in 0..20_000usize {
                    if let Ok(credit) = lease.try_reserve_unreported(64 + round % 4000) {
                        held.push(credit);
                    }
                    if held.len() > 64 {
                        // Half of the oldest credits drop here, half on worker 5.
                        for (n, credit) in held.drain(..32).enumerate() {
                            if n.is_multiple_of(2) {
                                hand_off.send(credit).unwrap();
                            }
                        }
                    }
                    // The shared word counts every charge and every idle core credit.
                    let (total, data) = unpack(budget.bytes.load(Ordering::Relaxed));
                    assert!(total as usize <= byte_limit && data as usize <= data_limit);
                }
            });
        }
        drop(hand_off);
        releaser.join().unwrap()
    });
    assert!(released_elsewhere > 0);
    let (total, data) = unpack(budget.bytes.load(Ordering::Relaxed));
    assert!(total as usize <= byte_limit && data as usize <= data_limit && data <= total);
    assert_eq!(budget.used(), (0, 0));
}
