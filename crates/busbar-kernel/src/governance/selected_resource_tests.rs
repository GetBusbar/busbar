// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

const INPUT: &str = "tokens.input";
const OUTPUT: &str = "tokens.output";
/// The name the unit-count rules of these tests give their unit: a sum the fixture plane
/// declares over the fixture's classes ([`install_fixture`]).
const UNIT: &str = "selected_rate_points";
/// The fixture plane: the rules' instance, whose own lane the holds count on.
const PLANE: &str = "plane-a";
const LANE: &str = "plane-a\u{1f}";
/// A class the fixture plane declares outside the unit.
const OUTSIDE: &str = "gadgets";

/// The fixture plane's declared sum: the unit adds every class these tests count, and not
/// [`OUTSIDE`].
fn install_fixture() {
    crate::governance::units::install_unit_sums(vec![crate::governance::units::UnitSum {
        name: UNIT.into(),
        plane: PLANE.into(),
        fallback: false,
        classes: vec![
            INPUT.into(),
            OUTPUT.into(),
            format!("tokens.native_input_{}", 41).into_boxed_str(),
            format!("tokens.native_output_{}", 41).into_boxed_str(),
        ]
        .into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

impl SelectedRates {
    /// The tests' entry: class names given as plain text are made shared here, then reserved
    /// exactly as a prepared attempt's are (`reserve_shared`), on the fixture plane's lane.
    fn reserve_terms<C: AsRef<str>>(
        self: &Arc<Self>,
        terms: impl IntoIterator<Item = RateTerms, IntoIter: ExactSizeIterator>,
        classes: &[C],
    ) -> Result<RateHold, RateRefusal> {
        install_fixture();
        let shared: Arc<[busbar_contract::kept::Text]> = classes
            .iter()
            .map(|class| busbar_contract::kept::off_path::text(class.as_ref()))
            .collect();
        self.reserve_shared(terms, &shared, &busbar_contract::kept::Text::fixed(LANE))
    }
}

fn rates(capacity: usize) -> (Arc<SelectedRates>, Arc<AtomicU64>) {
    let elapsed = Arc::new(AtomicU64::new(0));
    let rates = Arc::new(SelectedRates {
        cells: Sharded::new(),
        clock: RateClock {
            epoch: [1; 16],
            boot_ms: Some(0),
            started_ns: 0,
            elapsed: Some(elapsed.clone()),
        },
        unavailable: AtomicBool::new(false),
        capacity,
        leases: AtomicUsize::new(0),
        sweep_cursor: AtomicUsize::new(0),
    });
    (rates, elapsed)
}

fn rule(metric: RateMetric, threshold: u64) -> RateTerms {
    RateTerms {
        group_id: "engineering".into(),
        rule_id: match metric {
            RateMetric::Requests => "rpm",
            RateMetric::Unit(_) => "tpm",
        }
        .into(),
        key_id: "key-a".into(),
        instance: "plane-a".into(),
        resource: "resource-a".into(),
        metric,
        threshold,
    }
}

fn token(class: &str, amount: Option<i128>, authoritative: bool) -> EffectiveCount<'_> {
    EffectiveCount {
        class,
        quantity: amount.map(|n| Count::from_integer(n).unwrap()),
        counted: Count::ZERO,
        authoritative,
    }
}

fn view(amount: i128) -> EffectiveCountView<'static> {
    EffectiveCountView(vec![token(INPUT, Some(amount), true)])
}

/// A later batch of one attempt: `amount` beside the high-water `counted` its facts already hold.
fn after(amount: i128, counted: Count) -> EffectiveCountView<'static> {
    let mut view = view(amount);
    view.0[0].counted = counted;
    view
}

fn reserve(rates: &Arc<SelectedRates>, terms: Vec<RateTerms>) -> RateHold {
    rates.reserve_terms(terms, &[INPUT]).unwrap()
}

/// The rate state of `terms` as a read-only observation (no cell is created, nothing is reserved).
fn headroom_terms(
    rates: &SelectedRates,
    terms: impl IntoIterator<Item = RateTerms, IntoIter: ExactSizeIterator>,
) -> Result<Vec<RateSnapshot>, RateRefusal> {
    let captures = rates.capture(terms)?;
    if captures.is_empty() {
        return Ok(Vec::new());
    }
    let mut locks = rates.lock(&captures);
    let minute = rates.minute()?;
    Ok(captures
        .iter()
        .map(|row| {
            rates.prune_scope(row.map(&mut locks), &row.key, minute);
            rates.snapshot(row, &mut locks, minute, minute)
        })
        .collect())
}

fn inspect(rates: &SelectedRates, term: RateTerms) -> RateSnapshot {
    headroom_terms(rates, vec![term]).unwrap().remove(0)
}

#[test]
fn all_rows_refuse_atomically_and_unsent_drop_releases_only_its_slot() {
    let (rates, _) = rates(16);
    let rpm = rule(RateMetric::Requests, 1);
    let zero = rule(RateMetric::Unit(UNIT), 0);
    let denied = rates.reserve_terms(vec![rpm.clone(), zero], &[INPUT]);
    assert_eq!(denied.err().unwrap().kind, RateRefusalKind::Unit);
    assert_eq!(inspect(&rates, rpm.clone()).provisional_requests, 0);
    let held = reserve(&rates, vec![rpm.clone()]);
    assert_eq!(inspect(&rates, rpm.clone()).provisional_requests, 1);
    assert_eq!(
        rates
            .reserve_terms(vec![rpm.clone()], &[INPUT])
            .err()
            .unwrap()
            .kind,
        RateRefusalKind::Requests
    );
    drop(held);
    let mut sent = reserve(&rates, vec![rpm.clone()]);
    sent.commit().unwrap();
    drop(sent);
    let snapshot = inspect(&rates, rpm);
    assert_eq!(snapshot.provisional_requests, 0);
    assert_eq!(snapshot.committed_requests, 1);
}

#[test]
fn pre_send_release_precedes_fallback_and_preserves_peer_custody() {
    let (rates, _) = rates(16);
    let rpm = rule(RateMetric::Requests, 2);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let peer = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
    let cancelled = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
    assert_eq!(inspect(&rates, rpm.clone()).provisional_requests, 2);

    // Cancellation must complete this release before returning preparation custody.
    drop(cancelled);
    let snapshot = inspect(&rates, rpm.clone());
    assert_eq!(snapshot.provisional_requests, 1);
    assert_eq!(snapshot.committed_requests, 0);
    let snapshot = inspect(&rates, tpm.clone());
    assert_eq!(snapshot.known, Count::ZERO);
    assert!(!snapshot.uncertain);

    let fallback = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
    assert_eq!(inspect(&rates, rpm.clone()).provisional_requests, 2);
    drop(fallback);
    assert_eq!(inspect(&rates, rpm.clone()).provisional_requests, 1);
    drop(peer);
    assert_eq!(inspect(&rates, rpm).provisional_requests, 0);
    assert!(!inspect(&rates, tpm).uncertain);
}

#[test]
fn reservation_expiry_refunds_old_cell_and_never_current_committed_work() {
    let (rates, elapsed) = rates(16);
    let rpm = rule(RateMetric::Requests, 1);
    let mut old = reserve(&rates, vec![rpm.clone()]);
    elapsed.store(60_000, Ordering::Relaxed);
    let mut current = reserve(&rates, vec![rpm.clone()]);
    current.commit().unwrap();
    assert_eq!(
        old.commit().unwrap_err().kind,
        RateRefusalKind::ExpiredReservation
    );
    drop(old);
    let snapshot = inspect(&rates, rpm);
    assert_eq!(snapshot.committed_requests, 1);
    assert_eq!(snapshot.provisional_requests, 0);
}

#[test]
fn commit_rechecks_cap_raised_after_reservation_without_double_rpm() {
    let (rates, _) = rates(16);
    let rpm = rule(RateMetric::Requests, 3);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut first = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
    first.commit().unwrap();
    first.observe(&view(99)).unwrap();
    let mut delayed = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
    first
        .observe(&after(100, Count::from_integer(99).unwrap()))
        .unwrap();
    assert_eq!(delayed.commit().unwrap_err().kind, RateRefusalKind::Unit);
    let snapshot = inspect(&rates, rpm);
    assert_eq!(snapshot.committed_requests, 1);
    assert_eq!(snapshot.provisional_requests, 0);
}

#[test]
fn commit_rechecks_terminal_unknown_and_arithmetic_exhaustion() {
    for exhausted in [false, true] {
        let (rates, _) = rates(16);
        let rpm = rule(RateMetric::Requests, 4);
        let tpm = rule(RateMetric::Unit(UNIT), u64::MAX);
        let mut first = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
        first.commit().unwrap();
        let mut delayed = reserve(&rates, vec![rpm.clone(), tpm.clone()]);
        if exhausted {
            let mut second = reserve(&rates, vec![tpm.clone()]);
            second.commit().unwrap();
            let over = EffectiveCountView(vec![EffectiveCount {
                class: INPUT,
                quantity: Some(Count::from_micros(i128::MAX)),
                counted: Count::ZERO,
                authoritative: true,
            }]);
            first.observe(&over).unwrap();
            assert_eq!(
                second.observe(&view(1)).unwrap_err(),
                RateObservationError::Arithmetic
            );
        } else {
            first.finish(Coverage::Unknown).unwrap();
        }
        assert_eq!(
            delayed.commit().unwrap_err().kind,
            if exhausted {
                RateRefusalKind::ExhaustedArithmetic
            } else {
                RateRefusalKind::Uncertain
            }
        );
        assert_eq!(inspect(&rates, rpm).provisional_requests, 0);
    }
}

#[test]
fn highwater_never_refunds_downward_source_replacement_and_preserves_overshoot() {
    let (rates, _) = rates(16);
    let tpm = rule(RateMetric::Unit(UNIT), 25);
    let mut held = reserve(&rates, vec![tpm.clone()]);
    held.commit().unwrap();
    held.observe(&EffectiveCountView(vec![token(INPUT, Some(20), false)]))
        .unwrap();
    held.observe(&after(14, Count::from_integer(20).unwrap()))
        .unwrap();
    held.observe(&after(14, Count::from_integer(20).unwrap()))
        .unwrap();
    assert_eq!(
        inspect(&rates, tpm.clone()).known,
        Count::from_integer(20).unwrap()
    );
    held.observe(&after(30, Count::from_integer(20).unwrap()))
        .unwrap();
    held.finish(Coverage::Complete).unwrap();
    assert_eq!(
        inspect(&rates, tpm.clone()).known,
        Count::from_integer(30).unwrap()
    );
    assert_eq!(
        rates.reserve_terms(vec![tpm], &[INPUT]).err().unwrap().kind,
        RateRefusalKind::Unit
    );
}

#[test]
fn complete_requires_reported_zero_for_every_declared_physical_class() {
    let (rates, elapsed) = rates(16);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut partial = rates
        .reserve_terms(vec![tpm.clone()], &[INPUT, OUTPUT])
        .unwrap();
    partial.commit().unwrap();
    partial
        .observe(&EffectiveCountView(vec![
            token(INPUT, Some(0), true),
            token(OUTPUT, None, false),
        ]))
        .unwrap();
    assert_eq!(
        partial.finish(Coverage::Complete).unwrap_err(),
        RateObservationError::Incomplete
    );
    assert!(inspect(&rates, tpm.clone()).uncertain);
    elapsed.store(60_000, Ordering::Relaxed);
    let mut complete = rates
        .reserve_terms(vec![tpm.clone()], &[INPUT, OUTPUT])
        .unwrap();
    complete.commit().unwrap();
    complete
        .observe(&EffectiveCountView(vec![
            token(INPUT, Some(0), true),
            token(OUTPUT, Some(0), true),
        ]))
        .unwrap();
    complete.finish(Coverage::Complete).unwrap();
    assert!(!inspect(&rates, tpm).uncertain);
}

#[test]
fn one_complete_cross_window_attempt_cannot_clear_another_unknown() {
    let (rates, elapsed) = rates(16);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut first = reserve(&rates, vec![tpm.clone()]);
    let mut second = reserve(&rates, vec![tpm.clone()]);
    first.commit().unwrap();
    second.commit().unwrap();
    elapsed.store(60_000, Ordering::Relaxed);
    assert!(inspect(&rates, tpm.clone()).uncertain);
    first.observe(&view(0)).unwrap();
    first.finish(Coverage::Complete).unwrap();
    assert!(inspect(&rates, tpm.clone()).uncertain);
    second.finish(Coverage::Unknown).unwrap();
    assert!(inspect(&rates, tpm.clone()).uncertain);
    elapsed.store(120_000, Ordering::Relaxed);
    assert!(!inspect(&rates, tpm).uncertain);
}

#[test]
fn capacity_full_cross_window_unknown_retains_its_backing_lease_until_terminal_expiry() {
    let (rates, elapsed) = rates(1);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut held = reserve(&rates, vec![tpm.clone()]);
    held.commit().unwrap();
    elapsed.store(60_000, Ordering::Relaxed);
    drop(held);
    rates.sweep_all();
    assert!(inspect(&rates, tpm.clone()).uncertain);
    assert_eq!(rates.leases.load(Ordering::Relaxed), 1);
    let mut other = tpm.clone();
    other.key_id = "key-b".into();
    assert_eq!(
        rates
            .reserve_terms(vec![other.clone()], &[INPUT])
            .err()
            .unwrap()
            .kind,
        RateRefusalKind::StateCapacity
    );
    elapsed.store(120_000, Ordering::Relaxed);
    rates.sweep_all();
    assert!(!inspect(&rates, tpm).uncertain);
    assert_eq!(rates.leases.load(Ordering::Relaxed), 0);
    drop(reserve(&rates, vec![other]));
}

#[test]
fn churn_and_read_misses_do_not_leave_uncharged_scope_shells_without_maintenance() {
    let (rates, elapsed) = rates(1);
    for minute in 0..32 {
        let mut term = rule(RateMetric::Requests, 1);
        term.key_id = format!("key-{minute}").into();
        drop(reserve(&rates, vec![term.clone()]));
        elapsed.store((minute + 1) * 60_000, Ordering::Relaxed);
        inspect(&rates, term);
        let mut scopes = 0;
        let mut cells = 0;
        for index in 0..super::super::GOV_SHARDS {
            let map = rates.cells.shard_at(index).read();
            scopes += map.len();
            cells += map.values().map(|scope| scope.windows.len()).sum::<usize>();
        }
        assert_eq!(
            (scopes, cells, rates.leases.load(Ordering::Relaxed)),
            (0, 0, 0)
        );
    }
}

#[test]
fn stable_rule_revision_shares_and_structured_scope_keys_do_not_alias() {
    let (rates, _) = rates(16);
    let original = rule(RateMetric::Requests, 1);
    let mut held = reserve(&rates, vec![original.clone()]);
    held.commit().unwrap();
    let mut revised = original.clone();
    assert_eq!(
        rates
            .reserve_terms(vec![revised.clone()], &[INPUT])
            .err()
            .unwrap()
            .kind,
        RateRefusalKind::Requests
    );
    revised.threshold = 2;
    drop(reserve(&rates, vec![revised]));
    let mut a = original.clone();
    let mut b = original;
    a.group_id = "a:b".into();
    a.rule_id = "c".into();
    b.group_id = "a".into();
    b.rule_id = "b:c".into();
    assert_ne!(a.scope_key(), b.scope_key());
}

#[test]
fn independent_processes_do_not_share_rate_cells_and_clock_overflow_fails_closed() {
    let (first, _) = rates(16);
    let (second, _) = rates(16);
    let rpm = rule(RateMetric::Requests, 1);
    let mut a = reserve(&first, vec![rpm.clone()]);
    a.commit().unwrap();
    let mut b = reserve(&second, vec![rpm]);
    b.commit().unwrap();
    let (broken, elapsed) = rates(16);
    elapsed.store(u64::MAX, Ordering::Relaxed);
    assert_eq!(
        broken
            .reserve_terms(vec![rule(RateMetric::Requests, 1)], &[INPUT])
            .err()
            .unwrap()
            .kind,
        RateRefusalKind::ClockUnavailable
    );
}

#[test]
fn no_matching_rows_are_a_noop_even_without_a_usable_rate_clock() {
    let (rates, elapsed) = rates(1);
    elapsed.store(u64::MAX, Ordering::Relaxed);
    let mut hold = rates.reserve_terms(Vec::new(), &[] as &[&str]).unwrap();
    hold.commit().unwrap();
    hold.finish(Coverage::Complete).unwrap();
    assert!(headroom_terms(&rates, Vec::new()).unwrap().is_empty());
    assert_eq!(rates.leases.load(Ordering::Relaxed), 0);
}

#[test]
fn concurrent_reservations_cannot_both_take_the_last_rpm_slot() {
    let (rates, _) = rates(16);
    let start = Arc::new(std::sync::Barrier::new(2));
    let held = Arc::new(std::sync::Barrier::new(2));
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let rates = rates.clone();
            let start = start.clone();
            let held = held.clone();
            std::thread::spawn(move || {
                start.wait();
                let result = rates.reserve_terms(vec![rule(RateMetric::Requests, 1)], &[INPUT]);
                held.wait();
                result.is_ok()
            })
        })
        .collect();
    assert_eq!(
        threads
            .into_iter()
            .map(|thread| usize::from(thread.join().unwrap()))
            .sum::<usize>(),
        1
    );
    assert_eq!(
        inspect(&rates, rule(RateMetric::Requests, 1)).provisional_requests,
        0
    );
}

#[test]
fn a_later_terminal_latch_survives_earlier_expiry_and_releases_its_lease_once() {
    let (rates, elapsed) = rates(1);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut first = reserve(&rates, vec![tpm.clone()]);
    let mut second = reserve(&rates, vec![tpm.clone()]);
    first.commit().unwrap();
    second.commit().unwrap();
    elapsed.store(60_000, Ordering::Relaxed);
    first.finish(Coverage::Unknown).unwrap();
    elapsed.store(120_000, Ordering::Relaxed);
    second.finish(Coverage::Partial).unwrap();
    rates.sweep_all();
    assert!(inspect(&rates, tpm.clone()).uncertain);
    assert_eq!(rates.leases.load(Ordering::Relaxed), 1);
    elapsed.store(180_000, Ordering::Relaxed);
    rates.sweep_all();
    rates.sweep_all();
    assert!(!inspect(&rates, tpm).uncertain);
    assert_eq!(rates.leases.load(Ordering::Relaxed), 0);
}

#[test]
fn invalid_or_duplicate_class_views_do_not_mutate_known_usage() {
    let (rates, _) = rates(16);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut hold = rates
        .reserve_terms(vec![tpm.clone()], &[INPUT, OUTPUT])
        .unwrap();
    hold.commit().unwrap();
    let duplicate = EffectiveCountView(vec![
        token(INPUT, Some(3), true),
        token(INPUT, Some(4), true),
    ]);
    assert_eq!(
        hold.observe(&duplicate).unwrap_err(),
        RateObservationError::InvalidView
    );
    let negative = EffectiveCountView(vec![
        token(INPUT, Some(-1), true),
        token(OUTPUT, Some(3), true),
    ]);
    assert_eq!(
        hold.observe(&negative).unwrap_err(),
        RateObservationError::InvalidView
    );
    assert_eq!(inspect(&rates, tpm).known, Count::ZERO);
}

#[test]
fn a_class_outside_the_unit_does_not_count_toward_its_rate() {
    let (rates, _) = rates(16);
    let tpm = rule(RateMetric::Unit(UNIT), 10);
    let mut hold = rates
        .reserve_terms(vec![tpm.clone()], &[INPUT, OUTSIDE])
        .unwrap();
    hold.commit().unwrap();
    hold.observe(&EffectiveCountView(vec![
        token(INPUT, Some(4), true),
        token(OUTSIDE, Some(50), true),
    ]))
    .unwrap();
    // Only the unit's own class counts: 50 of a class outside it is not 50 of the unit.
    assert_eq!(
        inspect(&rates, tpm.clone()).known,
        Count::from_integer(4).unwrap()
    );
    drop(
        rates
            .reserve_terms(vec![tpm.clone()], &[INPUT, OUTSIDE])
            .expect("4 of 10 leaves the window open"),
    );
    // On a lane of another plane the fixture's sum is not declared: its classes count nothing.
    let classes: Arc<[busbar_contract::kept::Text]> =
        vec![busbar_contract::kept::Text::fixed(INPUT)].into();
    let mut foreign = rates
        .reserve_shared(
            vec![tpm.clone()],
            &classes,
            &busbar_contract::kept::Text::fixed("plane-b\u{1f}"),
        )
        .unwrap();
    foreign.commit().unwrap();
    foreign
        .observe(&EffectiveCountView(vec![token(INPUT, Some(9), true)]))
        .unwrap();
    assert_eq!(inspect(&rates, tpm).known, Count::from_integer(4).unwrap());
    foreign.finish(Coverage::Complete).unwrap();
    hold.finish(Coverage::Complete).unwrap();
}

#[test]
fn fractional_counts_reach_the_cap_without_rounding_or_clipping() {
    let (rates, _) = rates(16);
    let tpm = rule(RateMetric::Unit(UNIT), 1);
    let mut hold = reserve(&rates, vec![tpm.clone()]);
    hold.commit().unwrap();
    hold.observe(&EffectiveCountView(vec![EffectiveCount {
        class: INPUT,
        quantity: Some(Count::from_micros(999_999)),
        counted: Count::ZERO,
        authoritative: true,
    }]))
    .unwrap();
    drop(reserve(&rates, vec![tpm.clone()]));
    hold.observe(&after(1, Count::from_micros(999_999)))
        .unwrap();
    assert_eq!(
        rates.reserve_terms(vec![tpm], &[INPUT]).err().unwrap().kind,
        RateRefusalKind::Unit
    );
}

#[test]
fn retained_scope_key_storage_is_bounded_and_preallocated() {
    let mut term = rule(RateMetric::Unit(UNIT), 1);
    term.group_id = "g".repeat(128).into();
    term.rule_id = "r".repeat(128).into();
    term.key_id = "k".repeat(128).into();
    term.instance = "i".repeat(128).into();
    term.resource = "x".repeat(128).into();
    // The retained key is the terms' own shared handles: no byte of a part is copied.
    let key = term.scope_key();
    assert!(Arc::ptr_eq(&key.group_id, &term.group_id));
    assert!(Arc::ptr_eq(&key.rule_id, &term.rule_id));
    assert!(Arc::ptr_eq(&key.key_id, &term.key_id));
    assert!(Arc::ptr_eq(&key.instance, &term.instance));
    assert!(Arc::ptr_eq(&key.resource, &term.resource));
    assert_eq!(key.metric, term.metric);
}

#[test]
fn native_dynamic_physical_classes_survive_their_declaring_storage_and_reject_new_names() {
    use busbar_plugin_abi::plane::UNIT_COUNT;
    use busbar_ports::codec::fallback_usage::Declaration;
    use busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE;
    use busbar_ports::plane::UsageClass;

    let input = format!("tokens.native_input_{}", 41);
    let output = format!("tokens.native_output_{}", 41);
    let session = format!("request.native_{}", 41);
    let classes = vec![
        UsageClass {
            class: input.clone().into_boxed_str(),
            unit: UNIT_COUNT,
            expected_units: None,
        },
        UsageClass {
            class: output.clone().into_boxed_str(),
            unit: UNIT_COUNT,
            expected_units: None,
        },
        UsageClass {
            class: session.clone().into_boxed_str(),
            unit: UNIT_COUNT,
            expected_units: None,
        },
    ];
    let attempt_classes = vec![
        input.clone().into_boxed_str(),
        output.clone().into_boxed_str(),
    ];
    let frozen: Box<[Box<str>]> = Declaration::new(FB_ATTEMPT_USAGE, &classes, &attempt_classes)
        .unwrap()
        .physical_classes()
        .map(Box::<str>::from)
        .collect();
    assert_eq!(frozen.len(), 2);
    assert!(!frozen.iter().any(|class| class.as_ref() == session));
    drop(classes);
    drop(attempt_classes);

    let (rates, _) = rates(4);
    let tpm = rule(RateMetric::Unit(UNIT), 100);
    let mut hold = rates.reserve_terms(vec![tpm.clone()], &frozen).unwrap();
    drop(frozen);
    hold.commit().unwrap();
    hold.observe(&EffectiveCountView(vec![
        EffectiveCount {
            class: input.as_str(),
            quantity: Some(Count::from_integer(3).unwrap()),
            counted: Count::ZERO,
            authoritative: true,
        },
        EffectiveCount {
            class: output.as_str(),
            quantity: Some(Count::ZERO),
            counted: Count::ZERO,
            authoritative: true,
        },
    ]))
    .unwrap();
    let later_generation_class = format!("tokens.native_output_{}", 42);
    assert_eq!(
        hold.observe(&EffectiveCountView(vec![
            EffectiveCount {
                class: input.as_str(),
                quantity: Some(Count::from_integer(8).unwrap()),
                counted: Count::from_integer(3).unwrap(),
                authoritative: true
            },
            EffectiveCount {
                class: later_generation_class.as_str(),
                quantity: Some(Count::ZERO),
                counted: Count::ZERO,
                authoritative: true
            },
        ]))
        .unwrap_err(),
        RateObservationError::InvalidView
    );
    assert_eq!(inspect(&rates, tpm).known, Count::from_integer(3).unwrap());
    hold.finish(Coverage::Complete).unwrap();
    drop(input);
    drop(output);
}

#[tokio::test]
async fn publication_clock_failure_keeps_original_app_policy_epoch_and_governor() {
    use crate::config::transaction::{config_transaction, Outcome, TxnError};
    use crate::governance::selected_policy::{
        SelectedPolicy, SelectedTargetConfig, SelectedTargetKind,
    };
    let groups = |amount: u64| -> BTreeMap<String, crate::config::groups::GroupCfg> {
        busbar_contract::yaml::from_str(&format!(
            "team:\n  limits:\n    - {{id: rpm, upstream_resource: p/r, requests: {amount}, per: minute, per_key: true, enforcement: process}}"
        )).unwrap()
    };
    let target = SelectedTargetConfig {
        instance: "p",
        kind: SelectedTargetKind::Member,
        walk: "pool",
        member: "p\u{1f}member",
        resource: Some("r"),
        attempt_accounting: true,
    };
    let mut app = crate::inbound::native::tests::app();
    let owned = Arc::get_mut(&mut app).unwrap();
    let initial = groups(2);
    owned.cost = Arc::new(crate::cost::CostBasis::resolve_parts(None, 0, &initial));
    owned.governance = Some(Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    ));
    SelectedPolicy::compile(&initial, owned.cost.clone(), &[target], None)
        .unwrap()
        .install_initial(owned)
        .unwrap();
    let handle = Arc::new(crate::state::AppHandle::new(app));
    let prior = handle.load();
    let policy = prior.selected_policy.as_ref().unwrap().clone();
    let governor = prior.governance.as_ref().unwrap().selected_rates().clone();
    let epoch = prior.config_generation.load(Ordering::Acquire);
    let callbacks = Arc::new(AtomicUsize::new(0));
    let observed = callbacks.clone();
    handle.on_apply(Box::new(move |_| {
        observed.fetch_add(1, Ordering::AcqRel);
    }));
    let result: Result<(), TxnError> = config_transaction(&handle, |txn| {
        let prior = txn.app().clone();
        Ok(Outcome::asynchronous(async move {
            let mut next = (*prior).clone();
            next.publication_generation = crate::config::generation::reserve(Some(&prior))
                .await
                .map_err(TxnError::Validation)?;
            next.selected_predecessor = prior.selected_policy.clone();
            let changed = groups(7);
            next.cost = Arc::new(crate::cost::CostBasis::resolve_parts(None, 0, &changed));
            let pending = SelectedPolicy::compile(
                &changed,
                next.cost.clone(),
                &[target],
                next.selected_predecessor(),
            )
            .unwrap();
            next.prepare_selected_policy(pending)
                .map_err(TxnError::Validation)?;
            next.governance
                .as_ref()
                .unwrap()
                .selected_rates()
                .unavailable
                .store(true, Ordering::Release);
            Ok(Outcome::commit_async(Arc::new(next), async { Ok(()) }, ()))
        }))
    })
    .await;
    assert!(result.is_err());
    let current = handle.load();
    assert!(Arc::ptr_eq(&prior, &current));
    assert!(Arc::ptr_eq(
        &policy,
        current.selected_policy.as_ref().unwrap()
    ));
    assert_eq!(current.config_generation.load(Ordering::Acquire), epoch);
    assert!(Arc::ptr_eq(
        &governor,
        current.governance.as_ref().unwrap().selected_rates()
    ));
    assert_eq!(callbacks.load(Ordering::Acquire), 0);
}
