// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::future::Future;
use std::task::{Context, Poll};

fn budget(count: usize) -> Arc<ProcessAdmission> {
    ProcessAdmission::with_limits(count, 16, 4)
}

#[test]
fn data_cannot_take_operator_count_or_bytes() {
    let budget = budget(1);
    let data = budget.try_enter(AdmissionClass::Data).unwrap();
    let held = data.try_reserve(12).unwrap();
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    assert!(data.try_reserve(1).is_err());
    let operator = budget.try_enter(AdmissionClass::Operator).unwrap();
    let reserved = operator.try_reserve(4).unwrap();
    assert!(operator.try_reserve(1).is_err());
    assert!(budget.try_enter(AdmissionClass::Operator).is_err());
    assert_eq!(budget.used(), (16, 12));
    drop((held, reserved, data, operator));
    assert_eq!(budget.used(), (0, 0));
    assert_eq!(budget.counts.as_ref().unwrap().total.available_permits(), 2);
}

#[test]
fn operator_can_borrow_spare_capacity_and_overflow_changes_nothing() {
    let budget = budget(2);
    let first = budget.try_enter(AdmissionClass::Operator).unwrap();
    let _second = budget.try_enter(AdmissionClass::Operator).unwrap();
    let credit = first.try_reserve(16).unwrap();
    assert_eq!(budget.used(), (16, 0));
    assert!(first.try_reserve(usize::MAX).is_err());
    assert_eq!(budget.used(), (16, 0));
    drop(credit);
    assert_eq!(budget.used(), (0, 0));
}

#[tokio::test]
async fn one_slot_admits_exactly_one_request_and_zero_keeps_count_unlimited() {
    // A limit of one admits exactly one Data request (PM ruling 2026-11-17: a limit of 1 that
    // admits zero Data requests is a defect). CAPACITY-SHED-b: the Operator reserve sits above the
    // Data limit, so one Operator request still enters while that Data request is held.
    let one = budget(1);
    let data = one.try_enter(AdmissionClass::Data).unwrap();
    assert!(one.try_enter(AdmissionClass::Data).is_err());
    let operator = one.try_enter(AdmissionClass::Operator).unwrap();
    assert!(one.try_enter(AdmissionClass::Operator).is_err());
    assert!(one.try_enter(AdmissionClass::Data).is_err());
    drop((data, operator));
    // An Operator request held first never takes the one Data place.
    let _operator = one.try_enter(AdmissionClass::Operator).unwrap();
    let _data = one.try_enter(AdmissionClass::Data).unwrap();
    assert!(one.try_enter(AdmissionClass::Data).is_err());
    let unlimited = budget(0);
    let data: Vec<_> = (0..64)
        .map(|_| unlimited.try_enter(AdmissionClass::Data).unwrap())
        .collect();
    let credit = data[0].try_reserve(12).unwrap();
    assert!(data[1].try_reserve(1).is_err());
    let operator = unlimited.try_enter(AdmissionClass::Operator).unwrap();
    let _reserved = operator.try_reserve(4).unwrap();
    drop(credit);
    assert_eq!(unlimited.used(), (4, 0));
}

#[test]
fn production_floors_are_inside_the_configured_totals() {
    // CAPACITY-SHED-b: the configured 8192 is Data requests in flight (1.5.5's meaning); the
    // Operator reserve, (8192 / 16).clamp(1, 32) = 32, sits above it.
    let budget = ProcessAdmission::new(8192);
    let counts = budget.counts.as_ref().unwrap();
    assert_eq!(counts.total.available_permits(), 8192 + 32);
    assert_eq!(counts.data.available_permits(), 8192);
    // The reserve for every nonzero limit: at least one, one per sixteen, at most 32.
    for (max, reserve) in [(1, 1), (2, 1), (16, 1), (32, 2), (512, 32), (100_000, 32)] {
        let budget = ProcessAdmission::new(max);
        let counts = budget.counts.as_ref().unwrap();
        assert_eq!(counts.data.available_permits(), max);
        assert_eq!(counts.total.available_permits(), max + reserve);
    }
    assert_eq!(budget.byte_limit, 256 * 1024 * 1024);
    assert_eq!(budget.data_byte_limit, 224 * 1024 * 1024);
}

#[test]
fn the_validated_ceiling_builds_with_every_data_place_and_a_clipped_reserve() {
    // Configuration accepts up to Semaphore::MAX_PERMITS (1.5.5's ceiling). That limit builds:
    // Data keeps every configured place and only the reserve above it is clipped to fit.
    let max = tokio::sync::Semaphore::MAX_PERMITS;
    let budget = ProcessAdmission::new(max);
    let counts = budget.counts.as_ref().unwrap();
    assert_eq!(counts.data.available_permits(), max);
    assert_eq!(counts.total.available_permits(), max);
    // Just below the clip the reserve is partly kept, and Data is never reduced.
    let near = ProcessAdmission::new(max - 8);
    let counts = near.counts.as_ref().unwrap();
    assert_eq!(counts.data.available_permits(), max - 8);
    assert_eq!(counts.total.available_permits(), max);
    // 32 below the ceiling the full reserve fits.
    let full = ProcessAdmission::new(max - 32);
    let counts = full.counts.as_ref().unwrap();
    assert_eq!(counts.data.available_permits(), max - 32);
    assert_eq!(counts.total.available_permits(), max);
}

#[test]
fn backed_clones_and_independent_copies_retain_actual_storage_and_request() {
    let budget = budget(1);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let bytes = request.copy_input(b"abcd").unwrap().into_bytes();
    let clone = bytes.slice(1..3);
    let copy = request.copy_input(&clone).unwrap().into_bytes();
    assert_eq!(budget.used(), (6, 6));
    drop((request, bytes));
    assert_eq!(budget.used(), (6, 6));
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    drop(clone);
    assert_eq!(budget.used(), (2, 2));
    drop(copy);
    assert_eq!(budget.used(), (0, 0));
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
}

#[test]
fn split_merge_and_unique_gather_transfer_credit_without_double_charge() {
    let budget = budget(2);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut credit = request.try_reserve(8).unwrap();
    let split = credit.split(3).unwrap();
    assert_eq!(credit.len(), 5);
    assert_eq!(budget.used(), (8, 8));
    credit.try_merge(split).unwrap();
    assert_eq!(credit.len(), 8);
    assert!(credit.split(9).is_err());
    drop(credit);
    let mut first = request.copy_input(b"abcd").unwrap();
    first
        .try_append(request.copy_input(b"efgh").unwrap())
        .unwrap();
    assert_eq!(budget.used(), (8, 8));
    let whole = first.into_bytes();
    assert_eq!(&whole[..], b"abcdefgh");
    drop(whole);
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn credits_from_distinct_requests_do_not_retire_each_others_count() {
    let budget = budget(2);
    let a = budget.try_enter(AdmissionClass::Data).unwrap();
    let b = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut first = a.try_reserve(1).unwrap();
    let second = b.try_reserve(1).unwrap();
    let second = first.try_merge(second).unwrap_err();
    drop((a, b, first));
    assert_eq!(budget.used(), (1, 1));
    assert_eq!(budget.counts.as_ref().unwrap().data.available_permits(), 1);
    drop(second);
    assert_eq!(budget.counts.as_ref().unwrap().data.available_permits(), 2);
}

#[test]
fn sequential_messages_can_exceed_the_lifetime_byte_budget() {
    let budget = budget(2);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    for _ in 0..100 {
        let input = request.adopt_input(vec![1; 12]).unwrap();
        assert!(request.copy_input(b"x").is_err());
        drop(input);
        assert_eq!(budget.used(), (0, 0));
    }
}

#[test]
fn completed_pair_releases_total_before_data_at_an_observable_interleaving() {
    let budget = budget(1);
    let mut request = budget.try_enter(AdmissionClass::Data).unwrap();
    let observe = Arc::clone(&budget);
    Arc::get_mut(&mut request.0)
        .unwrap()
        .permits
        .get_mut()
        .unwrap_or_else(|p| p.into_inner())
        .after_total = Some(Box::new(move || {
        assert_eq!(observe.counts.as_ref().unwrap().data.available_permits(), 0);
        assert!(observe.try_enter(AdmissionClass::Data).is_err());
        assert!(observe.try_enter(AdmissionClass::Operator).is_ok());
    }));
    drop(request);
    assert_eq!(budget.counts.as_ref().unwrap().data.available_permits(), 1);
}

#[test]
fn cancellation_of_assigned_total_returns_it_before_the_data_guard() {
    let budget = budget(1);
    let first = budget.try_enter(AdmissionClass::Operator).unwrap();
    let second = budget.try_enter(AdmissionClass::Operator).unwrap();
    let counts = budget.counts.as_ref().unwrap();
    let data = Arc::clone(&counts.data).try_acquire_owned().unwrap();
    let mut acquisition = Box::pin(AcquirePair::new(Arc::clone(&counts.total), Some(data)));
    let observe = Arc::clone(&budget);
    acquisition.permits.after_total = Some(Box::new(move || {
        // The pending future had an assigned permit even though it was never polled again.
        assert_eq!(
            observe.counts.as_ref().unwrap().total.available_permits(),
            1
        );
        assert_eq!(observe.counts.as_ref().unwrap().data.available_permits(), 0);
        assert!(observe.try_enter(AdmissionClass::Data).is_err());
        assert!(observe.try_enter(AdmissionClass::Operator).is_ok());
    }));
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(acquisition.as_mut().poll(&mut cx).is_pending());
    drop(first);
    assert_eq!(
        counts.total.available_permits(),
        0,
        "assigned to the waiter"
    );
    drop(acquisition);
    drop(second);
    assert_eq!(counts.total.available_permits(), 2);
    assert_eq!(counts.data.available_permits(), 1);
}

#[test]
fn cancellation_after_acquired_total_before_delivery_preserves_release_order() {
    let budget = budget(1);
    let counts = budget.counts.as_ref().unwrap();
    let data = Arc::clone(&counts.data).try_acquire_owned().unwrap();
    let mut acquisition = Box::pin(AcquirePair::new(Arc::clone(&counts.total), Some(data)));
    acquisition.hold_after_acquire = true;
    let observe = Arc::clone(&budget);
    acquisition.permits.after_total = Some(Box::new(move || {
        assert_eq!(
            observe.counts.as_ref().unwrap().total.available_permits(),
            2
        );
        assert_eq!(observe.counts.as_ref().unwrap().data.available_permits(), 0);
        assert!(observe.try_enter(AdmissionClass::Data).is_err());
        assert!(observe.try_enter(AdmissionClass::Operator).is_ok());
    }));
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(acquisition.as_mut().poll(&mut cx).is_pending());
    assert_eq!(counts.total.available_permits(), 1);
    drop(acquisition);
    assert_eq!(counts.data.available_permits(), 1);
}

#[test]
fn network_only_retirement_wakes_stdio_and_partial_wait_cancels_cleanly() {
    let budget = budget(1);
    let network = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut waiting = Box::pin(budget.enter(AdmissionClass::Data));
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    drop(network);
    let Poll::Ready(Ok(stdio)) = waiting.as_mut().poll(&mut cx) else {
        panic!("network retirement alone must make stdio ready");
    };
    drop((waiting, stdio));
    let a = budget.try_enter(AdmissionClass::Operator).unwrap();
    let b = budget.try_enter(AdmissionClass::Operator).unwrap();
    let mut waiting = Box::pin(budget.enter(AdmissionClass::Data));
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    assert_eq!(budget.counts.as_ref().unwrap().data.available_permits(), 0);
    drop(waiting);
    assert_eq!(budget.counts.as_ref().unwrap().data.available_permits(), 1);
    drop((a, b));
}

#[test]
fn simultaneous_classes_keep_both_byte_counters_consistent() {
    let budget = budget(0);
    std::thread::scope(|scope| {
        for class in [AdmissionClass::Data, AdmissionClass::Operator] {
            let budget = Arc::clone(&budget);
            scope.spawn(move || {
                let request = budget.try_enter(class).unwrap();
                for _ in 0..1000 {
                    if let Ok(credit) = request.try_reserve(4) {
                        let (total, data) = budget.used();
                        assert!(data <= 12 && data <= total && total <= 16);
                        drop(credit);
                    }
                }
            });
        }
    });
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn incremental_input_charges_before_growth_and_retires_discarded_payload() {
    let budget = budget(2);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut input = request.adopt_input(Vec::new()).unwrap();
    input.try_extend_from_slice(b"line\r\n").unwrap();
    assert_eq!(input.as_ref(), b"line\r\n");
    assert_eq!(budget.used(), (6, 6));
    assert!(input.try_extend_from_slice(b"1234567").is_err());
    assert_eq!(
        input.as_ref(),
        b"line\r\n",
        "denied growth retains original bytes"
    );
    assert_eq!(budget.used(), (6, 6));
    input.truncate(4);
    assert_eq!(input.as_ref(), b"line");
    assert_eq!(budget.used(), (4, 4));
    input.clear();
    assert!(input.is_empty());
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn staged_credit_and_session_input_retain_the_admitted_request_until_consumed() {
    let budget = budget(1);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let credit = request.try_reserve(4).unwrap();
    let input = credit.into_input(b"data".to_vec()).unwrap();
    let session = input.into_session_input();
    drop(request);
    assert_eq!(session.bytes, b"data");
    assert!(session.custody.is_some());
    assert_eq!(budget.used(), (4, 4));
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    drop(session);
    assert_eq!(budget.used(), (0, 0));
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
}

#[test]
fn mismatched_precharged_storage_is_discarded_without_leaking_capacity() {
    let budget = budget(2);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let credit = request.try_reserve(1).unwrap();
    assert!(credit.into_input(b"too much".to_vec()).is_err());
    assert_eq!(budget.used(), (0, 0));
}

#[derive(Default)]
struct ReservationRecorder {
    visits: AtomicU64,
    increments: Arc<AtomicU64>,
}
impl metrics::Recorder for ReservationRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        self.visits.fetch_add(1, Ordering::Relaxed);
        assert_eq!(key.name(), crate::snapshot::ADMISSION_DENIED_TOTAL);
        assert!(key
            .labels()
            .any(|label| label.key() == "gate" && label.value() == "inbound_body_bytes"));
        metrics::Counter::from_arc(Arc::clone(&self.increments))
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        self.visits.fetch_add(1, Ordering::Relaxed);
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        self.visits.fetch_add(1, Ordering::Relaxed);
        metrics::Histogram::noop()
    }
}

#[test]
fn private_reservation_never_reenters_a_recorder_on_success_capacity_or_overflow() {
    let budget = budget(0);
    let recorder = ReservationRecorder::default();
    metrics::with_local_recorder(&recorder, || {
        assert_eq!(budget.reserve(AdmissionClass::Data, 12), Ok(12));
        assert!(budget.reserve(AdmissionClass::Data, 1).is_err());
        assert!(budget.reserve(AdmissionClass::Data, usize::MAX).is_err());
        assert_eq!(budget.used(), (12, 12));
        budget.release(AdmissionClass::Data, 12);
    });
    assert_eq!(
        recorder.visits.load(Ordering::Relaxed),
        0,
        "reservation under a registry guard must not look up any recorder handle"
    );
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn public_byte_denials_still_report_once_per_failed_attempt() {
    let budget = budget(2);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let recorder = ReservationRecorder::default();
    metrics::with_local_recorder(&recorder, || {
        let credit = request.try_reserve(12).unwrap();
        assert!(request.try_reserve(1).is_err());
        assert!(request.try_reserve(usize::MAX).is_err());
        drop(credit);
    });
    assert_eq!(recorder.increments.load(Ordering::Relaxed), 2);
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn unreported_credit_preserves_class_and_request_without_recorder_access() {
    let budget = budget(1);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let recorder = ReservationRecorder::default();
    let credit = metrics::with_local_recorder(&recorder, || {
        let credit = request.try_reserve_unreported(12).unwrap();
        assert!(request.try_reserve_unreported(1).is_err());
        assert!(request.try_reserve_unreported(usize::MAX).is_err());
        credit
    });
    assert_eq!(recorder.visits.load(Ordering::Relaxed), 0);
    assert_eq!(credit.request().class(), AdmissionClass::Data);
    drop(request);
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    assert_eq!(budget.used(), (12, 12));
    drop(credit);
    assert_eq!(budget.used(), (0, 0));
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
}
#[test]
fn connection_storage_charges_bytes_before_any_request_without_taking_count() {
    let budget = budget(2);
    let source = budget.connection_storage(AdmissionClass::Data);
    let credit = source.try_reserve(12).unwrap();
    assert_eq!(budget.used(), (12, 12));
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    assert!(request.try_reserve(1).is_err());
    drop(credit);
    assert_eq!(budget.used(), (0, 0));
    assert!(request.try_reserve(12).is_ok());
}

#[test]
fn connection_request_and_input_storage_share_one_class_transaction() {
    let budget = budget(2);
    let connection = budget.connection_storage(AdmissionClass::Data);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let inbound = request.try_reserve(4).unwrap();
    let staged = request.storage().try_reserve(4).unwrap();
    let tls = connection.try_reserve(4).unwrap();
    assert_eq!(budget.used(), (12, 12));
    assert!(connection.try_reserve(1).is_err());
    assert!(request.storage().try_reserve(1).is_err());
    let operator = budget.connection_storage(AdmissionClass::Operator);
    let floor = operator.try_reserve(4).unwrap();
    assert_eq!(budget.used(), (16, 12));
    assert!(operator.try_reserve(1).is_err());
    drop((inbound, staged, tls, floor));
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn erased_request_source_and_credit_retain_the_original_count() {
    let budget = budget(1);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let source = request.storage();
    drop(request);
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    let credit = source.try_reserve(7).unwrap();
    drop(source);
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    assert_eq!(budget.used(), (7, 7));
    drop(credit);
    assert_eq!(budget.used(), (0, 0));
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
}

#[test]
fn shared_storage_reservation_never_reenters_the_recorder() {
    let budget = budget(0);
    let connection = budget.connection_storage(AdmissionClass::Data);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let recorder = ReservationRecorder::default();
    metrics::with_local_recorder(&recorder, || {
        let first = connection.try_reserve(6).unwrap();
        let second = request.storage().try_reserve(6).unwrap();
        assert!(connection.try_reserve(1).is_err());
        assert!(request.storage().try_reserve(usize::MAX).is_err());
        drop((first, second));
    });
    assert_eq!(recorder.visits.load(Ordering::Relaxed), 0);
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn storage_splits_and_same_origin_merge_preserve_exact_weight() {
    let budget = budget(0);
    let source = budget.connection_storage(AdmissionClass::Data);
    let mut first = source.try_reserve(12).unwrap();
    let part = first.split(5).unwrap();
    assert_eq!(first.len(), 7);
    assert_eq!(part.len(), 5);
    assert_eq!(budget.used(), (12, 12));
    first.try_merge(part).unwrap();
    assert_eq!(first.len(), 12);
    assert!(first.split(13).is_err());
    assert_eq!(budget.used(), (12, 12));
    drop(first);
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn storage_merge_rejects_different_original_requests_without_retiring_either() {
    let budget = budget(0);
    let first = budget.try_enter(AdmissionClass::Data).unwrap();
    let second = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut a = first.storage().try_reserve(3).unwrap();
    let b = second.storage().try_reserve(4).unwrap();
    let b = a.try_merge(b).unwrap_err();
    assert_eq!(budget.used(), (7, 7));
    assert_eq!((a.len(), b.len()), (3, 4));
    drop((a, b));
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn concurrent_sources_never_borrow_the_operator_floor() {
    let budget = budget(0);
    let source = budget.connection_storage(AdmissionClass::Data);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let source = source.clone();
            let budget = Arc::clone(&budget);
            scope.spawn(move || {
                for _ in 0..1000 {
                    let credit = source.try_reserve(3);
                    let (total, data) = budget.used();
                    assert!(data <= 12 && data <= total && total <= 16);
                    drop(credit);
                }
            });
        }
    });
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn repeatedly_erased_same_request_sources_merge_without_losing_count() {
    let budget = budget(1);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut first = request.storage().try_reserve(3).unwrap();
    let second = request.storage().try_reserve(4).unwrap();
    first.try_merge(second).unwrap();
    drop(request);
    assert_eq!(first.len(), 7);
    assert!(budget.try_enter(AdmissionClass::Data).is_err());
    drop(first);
    assert_eq!(budget.used(), (0, 0));
    assert!(budget.try_enter(AdmissionClass::Data).is_ok());
}

#[test]
fn mixed_concurrent_storage_and_input_credits_preserve_both_ceilings() {
    let budget = budget(0);
    let data = budget.try_enter(AdmissionClass::Data).unwrap();
    let operator = budget.try_enter(AdmissionClass::Operator).unwrap();
    let sources = [
        data.storage(),
        operator.storage(),
        budget.connection_storage(AdmissionClass::Data),
        budget.connection_storage(AdmissionClass::Operator),
    ];
    std::thread::scope(|scope| {
        for source in sources {
            let budget = Arc::clone(&budget);
            scope.spawn(move || {
                for _ in 0..1000 {
                    let credit = source.try_reserve(3);
                    let (total, data) = budget.used();
                    assert!(data <= 12 && data <= total && total <= 16);
                    drop(credit);
                }
            });
        }
        for request in [data, operator] {
            let budget = Arc::clone(&budget);
            scope.spawn(move || {
                for _ in 0..1000 {
                    let credit = request.try_reserve_unreported(3);
                    let (total, data) = budget.used();
                    assert!(data <= 12 && data <= total && total <= 16);
                    drop(credit);
                }
            });
        }
    });
    assert_eq!(budget.used(), (0, 0));
}

#[test]
fn request_identity_distinguishes_admissions_in_the_same_process_and_class() {
    let budget = ProcessAdmission::with_limits(4, 32, 8);
    let first = budget.try_enter(AdmissionClass::Data).unwrap();
    let shared = first.clone();
    let second = budget.try_enter(AdmissionClass::Data).unwrap();
    let operator = budget.try_enter(AdmissionClass::Operator).unwrap();
    let other_budget = ProcessAdmission::with_limits(4, 32, 8);
    let other = other_budget.try_enter(AdmissionClass::Data).unwrap();

    assert!(first.same_request(&first));
    assert!(first.same_request(&shared));
    assert!(shared.same_request(&first));
    assert!(!first.same_request(&second));
    assert!(!second.same_request(&first));
    assert!(!first.same_request(&operator));
    assert!(!first.same_request(&other));
    let input = first.copy_input(b"owned").unwrap();
    assert!(input.request().same_request(&first));
    assert!(!input.request().same_request(&second));
    drop(first);
    assert!(input.request().same_request(&shared));
    assert_eq!(budget.used(), (5, 5));
    drop(input);
    assert_eq!(budget.used(), (0, 0));
}
