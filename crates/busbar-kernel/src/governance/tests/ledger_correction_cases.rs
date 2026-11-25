// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::governance::recovery::{
    tests::Journal, RecoveryKind, RecoveryResolution, RecoveryState, RecoveryVerdict,
};
use busbar_contract::json;

const MODEL: &str = "m";
const INITIAL_INPUT: u64 = 100;
const SUBTRACT_INPUT: i64 = -60;
const CORRECTED_INPUT: u64 = 40;
const CONCURRENT_INPUT: u64 = 7;
const NEXT_WINDOW_INPUT: u64 = 11;

fn correction<'a>(
    key: &'a VirtualKey,
    delta: &'a BTreeMap<String, i64>,
    now: u64,
) -> super::super::Adjustment<'a> {
    super::super::Adjustment {
        key_id: &key.id,
        set: "",
        lane: MODEL,
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: u64::try_from(std::time::Duration::from_secs(now).as_millis()).unwrap(),
        delta,
        now,
    }
}
fn input(row: &UsageLedger) -> u64 {
    row.lanes
        .iter()
        .filter(|row| row.lane == MODEL)
        .map(|row| {
            Count::from_stored(
                row.usage_units
                    .get(busbar_contract::test_units::UNIT_INPUT)
                    .copied()
                    .unwrap_or(0),
                row.scale,
            )
            .unwrap()
            .whole_for_test()
        })
        .sum()
}
fn delta() -> BTreeMap<String, i64> {
    BTreeMap::from([(
        busbar_contract::test_units::UNIT_INPUT.into(),
        SUBTRACT_INPUT,
    )])
}

async fn metered_entry(store: &CoreStore, key: &VirtualKey, era: RawRateEra, now: u64) {
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: key.id.clone(),
            bucket: super::super::metering_bucket(now),
            lane: MODEL.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: era.entry_id.unwrap().metering_version(),
            priced_from_ms: era.effective_from,
            usage_units: BTreeMap::from([(
                busbar_contract::test_units::UNIT_INPUT.to_string(),
                i128::from(INITIAL_INPUT),
            )]),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn correcting_one_day_drains_its_share_before_using_historical_capacity_by_class() {
    use busbar_contract::records::LaneTokensDelta;
    use busbar_contract::test_units::{UNIT_INPUT, UNIT_OUTPUT};
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_day_refill", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let yesterday = now - 86_400;
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
    let historical = UsageDelta {
        lanes: vec![LaneTokensDelta {
            scale: 0,
            lane: MODEL.into(),
            usage_units: BTreeMap::from([(UNIT_INPUT.into(), 7)]),
        }],
        ..Default::default()
    };
    let era_bucket = era_bucket(&key.id);
    store
        .ledger()
        .add_usage(&key.id, 0, &historical)
        .await
        .unwrap();
    store
        .ledger()
        .add_usage(&era_bucket, 0, &dated_delta(&historical, raw))
        .await
        .unwrap();
    for (at, n) in [(yesterday, 11), (now, 3)] {
        gov.record_usage_served_in_era(&cm, &key, "", MODEL, None, &toks(n, 1), at, raw);
    }
    gov.flush_metering().await;
    metered_entry(store.core().as_ref(), &key, raw, now).await;
    for (delta, output, balance, remaining) in [
        (-3, 0, 0, 7),
        (-2, -1, 0, 5),
        (3, 0, 3, 5),
        (-4, 0, 0, 4),
        (5, 0, 5, 4),
    ] {
        let changes = BTreeMap::from([
            (UNIT_INPUT.to_owned(), delta),
            (UNIT_OUTPUT.to_owned(), output),
        ]);
        let adj = super::super::Adjustment {
            entry_era: raw.effective_from,
            entry_id: raw.entry_id,
            ..correction(&key, &changes, now)
        };
        gov.adjust_usage_async(&cm, &adj).await.unwrap().unwrap();
        let plain = store.ledger().get_usage(&key.id, 0).await.unwrap();
        let dated = store.ledger().get_usage(&era_bucket, 0).await.unwrap();
        assert_eq!(input(&plain), remaining + 11 + balance);
        if delta == -2 {
            let name = cohort_lane(BudgetEra::at(raw, now), MODEL);
            assert!(!dated.lanes.iter().any(|m| m.lane == name));
        }
        for (cohort, expected) in [
            (BudgetEra::from(raw), remaining),
            (BudgetEra::at(raw, yesterday), 11),
            (BudgetEra::at(raw, now), balance),
        ] {
            let name = cohort_lane(cohort, MODEL);
            let count = dated
                .lanes
                .iter()
                .find(|m| m.lane == name)
                .and_then(|m| {
                    m.usage_units
                        .get(UNIT_INPUT)
                        .map(|n| Count::from_stored(*n, m.scale).unwrap().whole_for_test())
                })
                .unwrap_or(0);
            assert_eq!(count, expected, "{cohort:?}");
        }
    }
    let changes = BTreeMap::from([(UNIT_INPUT.to_owned(), -10)]);
    let adj = super::super::Adjustment {
        entry_era: raw.effective_from,
        entry_id: raw.entry_id,
        ..correction(&key, &changes, now)
    };
    assert!(matches!(
        gov.adjust_usage_async(&cm, &adj).await.unwrap(),
        Err(super::super::AdjustRefused::Exceeds { count, .. }) if count.whole_for_test() == 9
    ));
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        20
    );
}

#[tokio::test]
async fn exact_entry_correction_cannot_take_counts_from_a_same_timestamp_sibling() {
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_exact_entry", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let first = RawRateEra::entry(0, EntryId([3; 12]));
    let second = RawRateEra::entry(0, EntryId([4; 12]));
    gov.record_usage_served_in_era(
        &cm,
        &key,
        "",
        MODEL,
        None,
        &toks(INITIAL_INPUT, 0),
        now,
        first,
    );
    metered_entry(store.core().as_ref(), &key, first, now).await;
    metered_entry(store.core().as_ref(), &key, second, now).await;
    let delta = delta();
    let mut adj = correction(&key, &delta, now);
    adj.entry_era = 0;
    adj.entry_id = second.entry_id;
    assert!(
        matches!(
            gov.adjust_usage_async(&cm, &adj).await.unwrap(),
            Err(super::super::AdjustRefused::Unplaced { .. })
        ),
        "matching timestamp and metering do not give the sibling ownership of raw counts"
    );
    adj.entry_id = first.entry_id;
    gov.adjust_usage_async(&cm, &adj).await.unwrap().unwrap();
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT
    );
}

#[tokio::test]
async fn resumed_correction_does_not_treat_a_different_exact_entry_as_the_original_intent() {
    let store = Arc::new(FlakyStore::new().await);
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_exact_intent", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let first = RawRateEra::entry(0, EntryId([5; 12]));
    let second = RawRateEra::entry(0, EntryId([6; 12]));
    gov.record_usage_served_in_era(
        &cm,
        &key,
        "",
        MODEL,
        None,
        &toks(INITIAL_INPUT, 0),
        now,
        first,
    );
    metered_entry(store.core().as_ref(), &key, first, now).await;
    metered_entry(store.core().as_ref(), &key, second, now).await;
    store
        .lose_correction_reply
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let delta = delta();
    let mut adj = correction(&key, &delta, now);
    adj.entry_era = 0;
    adj.entry_id = first.entry_id;
    assert!(gov.adjust_usage_async(&cm, &adj).await.is_err());
    adj.entry_id = second.entry_id;
    assert!(
        matches!(
            gov.adjust_usage_async(&cm, &adj).await.unwrap(),
            Err(super::super::AdjustRefused::Unplaced { .. })
        ),
        "receipt for the first exact entry does not accept a second entry's intent"
    );
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT
    );
}

#[tokio::test]
async fn correction_acceptance_durably_captures_unflushed_raw_counts_and_fee_epochs() {
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_capture", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    gov.try_admit(&cm, &key, "", now).unwrap();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    gov.adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .unwrap()
        .unwrap();
    let row = store.ledger().get_usage(&key.id, 0).await.unwrap();
    assert_eq!(
        (row.requests, row.billable_requests, input(&row)),
        (1, 1, CORRECTED_INPUT)
    );
    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    restarted.hydrate_budgets_async(&cm, now).await.unwrap();
    assert_eq!(
        restarted
            .usage_for_async(&cm, &key.id, now)
            .await
            .unwrap()
            .unwrap()
            .unit_count("tokens")
            .whole_for_test(),
        CORRECTED_INPUT
    );
    gov.flush_budgets().await;
    assert_eq!(
        store.ledger().get_usage(&key.id, 0).await.unwrap(),
        row,
        "captured facts are already acknowledged"
    );
    let era_row = store
        .ledger()
        .get_usage(&super::super::era_bucket(&key.id), 0)
        .await
        .unwrap();
    if era_now() != 0 {
        assert!(era_row.lanes.iter().any(|model| {
            model.lane == cohort_tag(BudgetEra::at(RawRateEra::legacy(era_now()), now))
                && model
                    .usage_units
                    .get(super::super::ERA_FEE_UNIT)
                    .is_some_and(|n| Count::from_stored(*n, model.scale).unwrap() == Count::ONE)
        }));
    }
}

#[tokio::test]
async fn correction_captures_u64_local_facts_without_signed_saturation() {
    const ABOVE_SIGNED_COUNT: u64 = i64::MAX as u64 + 17;
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_unsigned_capture", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    gov.record_usage(&cm, &key, "", MODEL, &toks(ABOVE_SIGNED_COUNT, 0), now);
    metered(&gov, &key.id, MODEL, ABOVE_SIGNED_COUNT, now).await;
    let delta = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.into(), -1)]);
    gov.adjust_usage_async(&cm, &correction(&key, &delta, now))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        ABOVE_SIGNED_COUNT - 1
    );
    gov.record_usage(&cm, &key, "", MODEL, &toks(CONCURRENT_INPUT, 0), now);
    gov.flush_budgets().await;
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        ABOVE_SIGNED_COUNT - 1 + CONCURRENT_INPUT
    );
}

#[tokio::test]
async fn rolled_large_raw_debt_survives_legacy_flush_and_is_captured_by_correction() {
    const LARGE_INPUT: u64 = i64::MAX as u64 + INITIAL_INPUT;
    const GROUP_BUCKET: &str = "group:g@minute";
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_large_roll", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let cm = minute_fee_model();
    let now = crate::governance::budget_window(super::super::WINDOW_MINUTE, crate::store::now());
    let next = super::super::window_end(super::super::WINDOW_MINUTE, now).unwrap();
    gov.record_usage(&cm, &key, "", MODEL, &toks(LARGE_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, LARGE_INPUT, now).await;
    gov.try_admit(&cm, &key, "", next).unwrap();
    gov.flush_budgets().await;
    assert_eq!(
        input(&store.ledger().get_usage(GROUP_BUCKET, now).await.unwrap()),
        LARGE_INPUT,
        "ordinary chunks persist the entire raw debt before correction"
    );
    gov.adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        input(&store.ledger().get_usage(GROUP_BUCKET, now).await.unwrap()),
        LARGE_INPUT - SUBTRACT_INPUT.unsigned_abs()
    );
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        LARGE_INPUT - SUBTRACT_INPUT.unsigned_abs()
    );
    gov.flush_budgets().await;
    assert_eq!(
        input(&store.ledger().get_usage(GROUP_BUCKET, now).await.unwrap()),
        LARGE_INPUT - SUBTRACT_INPUT.unsigned_abs()
    );
    assert_eq!(
        store
            .ledger()
            .get_usage(GROUP_BUCKET, next)
            .await
            .unwrap()
            .requests,
        1
    );
}

#[tokio::test]
async fn unknown_correction_retains_exact_identity_through_another_error_and_background_recovery() {
    let store = Arc::new(FlakyStore::new().await);
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_unknown", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    store
        .lose_correction_reply
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let delta = delta();
    let adj = correction(&key, &delta, now);
    assert!(gov.adjust_usage_async(&cm, &adj).await.is_err());
    assert!(gov.usage_for_async(&cm, &key.id, now).await.is_err());
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT
    );
    gov.record_usage(&cm, &key, "", MODEL, &toks(CONCURRENT_INPUT, 0), now);
    store.set_down(true);
    assert!(gov.adjust_usage_async(&cm, &adj).await.is_err());
    assert!(
        gov.hydrate_budgets_async(&cm, now).await.is_err(),
        "hydration cannot replace unresolved facts"
    );
    store.set_down(false);
    gov.flush_budgets().await;

    gov.adjust_usage_async(&cm, &adj).await.unwrap().unwrap();
    gov.flush_budgets().await;
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT + CONCURRENT_INPUT
    );
    let calls = store.correction_calls.lock().unwrap();
    assert!(calls.len() > 1);
    assert!(
        calls.windows(2).all(|pair| pair[0] == pair[1]),
        "every replay keeps exact id and body"
    );
}

/// STORE-TRANSACTIONS §8 item 19: a correction sent from this process a day and a second ago is
/// resent with its exact operation while its slot is held; the store replays Applied. No
/// "receipt retention expired" give-up, no LandedUnknown.
#[tokio::test]
async fn a_day_old_correction_sent_here_resends_its_operation_and_applies_once() {
    let store = Arc::new(FlakyStore::new().await);
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(Arc::new(Journal::default()))
        .await
        .unwrap();
    let key = key("vk_correction_day_old", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    store
        .lose_correction_reply
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let delta = delta();
    let adj = correction(&key, &delta, now);
    assert!(gov.adjust_usage_async(&cm, &adj).await.is_err());
    // The recovery book keys a correction by its request operation; read it from the book itself
    // rather than from the store fixture's observed commit.
    let operation = gov
        .selected_recovery_events()
        .into_iter()
        .find(|event| event.kind == RecoveryKind::Correction)
        .expect("the sent correction is selected in the recovery book")
        .operation_id;
    gov.backdate_recovery_send(operation);
    gov.adjust_usage_async(&cm, &adj).await.unwrap().unwrap();
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT,
        "the resend replays the applied correction"
    );
    let calls = store.correction_calls.lock().unwrap();
    assert_eq!(calls.len(), 2, "exactly one resend");
    assert_eq!(calls[0], calls[1], "the resend keeps the exact id and body");
}

#[tokio::test]
async fn accrual_refund_and_roll_update_both_reserved_raw_branches() {
    let store = Arc::new(FlakyStore::new().await);
    let gov = Arc::new(
        GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap(),
    );
    let key = key("vk_correction_concurrent", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let cm = minute_fee_model();
    let now = crate::governance::budget_window(super::super::WINDOW_MINUTE, crate::store::now());
    let next = super::super::window_end(super::super::WINDOW_MINUTE, now).unwrap();
    let charged = gov.try_admit(&cm, &key, "", now).unwrap();
    gov.try_admit(&cm, &key, "", now).unwrap();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    let (mutator, mutated_key) = (gov.clone(), key.clone());
    *store.before_add.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            let cm = minute_fee_model();
            mutator.record_usage(
                &cm,
                &mutated_key,
                "",
                MODEL,
                &toks(CONCURRENT_INPUT, 0),
                now,
            );
            mutator.refund_charge(charged.charge());
            mutator.try_admit(&cm, &mutated_key, "", next).unwrap();
            mutator.record_usage(
                &cm,
                &mutated_key,
                "",
                MODEL,
                &toks(NEXT_WINDOW_INPUT, 0),
                next,
            );
        })
    }));
    gov.adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .unwrap()
        .unwrap();
    gov.flush_budgets().await;
    gov.flush_budgets().await;
    const GROUP_BUCKET: &str = "group:g@minute";
    assert_eq!(
        minute_row(store.core().as_ref(), GROUP_BUCKET, now).await,
        (2, 1, CORRECTED_INPUT + CONCURRENT_INPUT, 0)
    );
    assert_eq!(
        minute_row(store.core().as_ref(), GROUP_BUCKET, next).await,
        (1, 1, NEXT_WINDOW_INPUT, 0)
    );
    let row = store.ledger().get_usage(&key.id, 0).await.unwrap();
    assert_eq!(
        (row.requests, row.billable_requests, input(&row)),
        (3, 2, CORRECTED_INPUT + CONCURRENT_INPUT + NEXT_WINDOW_INPUT)
    );
}

#[tokio::test]
async fn correction_excludes_a_same_window_inflight_flush_without_changing_raw_facts() {
    let store = Arc::new(FlakyStore::new().await);
    let gov = Arc::new(
        GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap(),
    );
    let key = key("vk_correction_flush_collision", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    let (corrector, corrected_key) = (gov.clone(), key.clone());
    *store.before_add.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            assert!(corrector
                .adjust_usage_async(&model(&[]), &correction(&corrected_key, &delta(), now))
                .await
                .is_err());
        })
    }));
    gov.flush_budgets().await;
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        INITIAL_INPUT
    );
    assert!(gov
        .usage_adjustments_async(crate::governance::metering_bucket(now))
        .await
        .unwrap()
        .is_empty());
    gov.adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT
    );
}

#[tokio::test]
async fn a_future_usage_epoch_refuses_both_signs_without_changing_recorded_facts() {
    for change in [-1, 1] {
        let store = crate::real_store::core().await;
        let gov = GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap();
        let key = key("vk_correction_future", None);
        store.identity().put_key(&key).await.unwrap();
        let cm = model(&[]);
        let now = crate::store::now();
        let future = crate::store::now_ms() + 60_000;
        gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
        metered(&gov, &key.id, MODEL, INITIAL_INPUT, future / 1_000).await;
        gov.flush_budgets().await;
        let day = super::super::metering_bucket(future / 1_000);
        let facts = async || {
            (
                store.ledger().get_usage(&key.id, 0).await.unwrap(),
                store
                    .ledger()
                    .get_usage(&super::super::era_bucket(&key.id), 0)
                    .await
                    .unwrap(),
                store
                    .ledger()
                    .get_usage(super::super::ADJUST_UP_BUCKET, day)
                    .await
                    .unwrap(),
                store
                    .ledger()
                    .get_usage(super::super::ADJUST_DOWN_BUCKET, day)
                    .await
                    .unwrap(),
                store.ledger().list_metering(day).await.unwrap(),
                gov.usage_adjustments_async(day).await.unwrap(),
                gov.usage_for_async(&cm, &key.id, now).await.unwrap(),
            )
        };
        let before = facts().await;
        let delta = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.into(), change)]);
        let adj = super::super::Adjustment {
            rate_card_epoch_ms: future,
            ..correction(&key, &delta, now)
        };
        let result = gov.adjust_usage_async(&cm, &adj).await.unwrap();
        assert!(
            result.is_err(),
            "a future epoch must be refused: {result:?}"
        );
        assert!(matches!(
            result,
            Err(super::super::AdjustRefused::FutureEpoch { at, now })
                if at == future && now < future
        ));
        assert_eq!(
            facts().await,
            before,
            "no ledger or metering fact may change"
        );
    }
}

#[tokio::test]
async fn conditional_conflict_revalidates_shared_rows_and_preserves_common_refund_and_usage() {
    const GROUP_BUCKET: &str = "group:g@minute";
    const FOREIGN_REQUESTS: i64 = 5;
    let store = Arc::new(FlakyStore::new().await);
    let gov = Arc::new(
        GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap(),
    );
    let key = key("vk_correction_revalidation", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let cm = minute_fee_model();
    let now = crate::governance::budget_window(super::super::WINDOW_MINUTE, crate::store::now());
    let grant = gov.try_admit(&cm, &key, "", now).unwrap();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    let (writer, mutator, mutated_key) = (store.clone(), gov.clone(), key.clone());
    *store.before_add.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            writer
                .inner
                .ledger()
                .add_usage(
                    GROUP_BUCKET,
                    now,
                    &UsageDelta {
                        requests: FOREIGN_REQUESTS,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            mutator.record_usage(
                &minute_fee_model(),
                &mutated_key,
                "",
                MODEL,
                &toks(CONCURRENT_INPUT, 0),
                now,
            );
            mutator.refund_charge(grant.charge());
        })
    }));
    gov.adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .unwrap()
        .unwrap();
    gov.flush_budgets().await;
    assert_eq!(
        minute_row(store.core().as_ref(), GROUP_BUCKET, now).await,
        (
            1 + FOREIGN_REQUESTS as u64,
            0,
            CORRECTED_INPUT + CONCURRENT_INPUT,
            0
        )
    );
    let calls = store.correction_calls.lock().unwrap();
    assert_eq!(
        calls.len(),
        2,
        "a changed conditional basis is rebuilt once"
    );
    assert_ne!(calls[0].op_id, calls[1].op_id);
    let group_row = |request: &ObservedCorrection| {
        request
            .usage
            .iter()
            .find(|change| change.address.bucket_id == GROUP_BUCKET)
            .unwrap()
            .clone()
    };
    assert_eq!(group_row(&calls[0]).expected.requests, 0);
    assert_eq!(
        group_row(&calls[1]).expected.requests,
        FOREIGN_REQUESTS as u64
    );
    assert_eq!(
        group_row(&calls[1]).replacement.requests,
        1 + FOREIGN_REQUESTS as u64
    );
    assert_eq!(group_row(&calls[1]).replacement.billable_requests, 0);
}

#[tokio::test]
async fn correction_common_positives_keep_same_timestamp_fee_refunds_in_both_raw_branches() {
    let old = RawRateEra::entry(0, EntryId([1; 12]));
    let new = RawRateEra::entry(0, EntryId([2; 12]));
    for roll in [false, true] {
        let mut before = BudgetCell::fresh(0);
        before.requests = 1;
        before.billable_requests = 1;
        before.fee_eras.charge(old.into());
        before
            .accrue_raw(MODEL, old, &whole_counts(&toks(INITIAL_INPUT, 0)))
            .unwrap();
        let mut accepted = before.clone();
        accepted.lanes[0].cur.insert(
            busbar_contract::test_units::UNIT_INPUT.into(),
            whole_count(CORRECTED_INPUT),
        );
        accepted.lanes[0].flushed = accepted.lanes[0].cur.clone();
        accepted.lanes[0].flushed_era = accepted.lanes[0].cur.clone();
        accepted.flushed_requests = 1;
        accepted.flushed_billable_requests = 1;
        accepted.flushed_fee_eras = accepted.fee_eras.clone();
        before.correction = Some(Box::new(CorrectionBranch {
            op_id: crate::door::op_id(),
            window: 0,
            accepted,
        }));
        before.mutate(|branch| {
            branch.requests += 1;
            branch.fee_eras.refund(old.into());
            branch.fee_eras.charge(new.into());
            branch
                .accrue_raw(MODEL, new, &whole_counts(&toks(CONCURRENT_INPUT, 0)))
                .unwrap();
        });
        if roll {
            before.roll(60);
        }
        let (positive, dated) = GovState::take_correction_positives(&mut before, 0)
            .unwrap()
            .unwrap();
        assert_eq!((positive.requests, positive.billable_requests), (1, 1));
        let units = |debt: &ExactUsageDelta, model: &str, unit: &str| {
            let micros = debt
                .lanes
                .iter()
                .find(|row| row.lane == model)
                .and_then(|row| row.usage_units.get(unit))
                .copied()
                .unwrap_or(0);
            assert_eq!(micros % 1_000_000, 0);
            micros / 1_000_000
        };
        assert_eq!(
            units(&positive, MODEL, busbar_contract::test_units::UNIT_INPUT),
            i128::from(CONCURRENT_INPUT)
        );
        assert_eq!(
            units(
                &dated,
                &era_lane(new, MODEL),
                busbar_contract::test_units::UNIT_INPUT
            ),
            i128::from(CONCURRENT_INPUT)
        );
        assert_eq!(units(&dated, &era_tag(new), ERA_FEE_UNIT), 1);
        assert_eq!(units(&dated, &era_tag(old), ERA_FEE_UNIT), 0);
        let branch = &before.correction.as_ref().unwrap().accepted;
        let debt = if roll {
            branch
                .rolled_eras
                .iter()
                .find(|(window, _)| *window == 0)
                .unwrap()
                .1
                .clone()
        } else {
            ExactUsageDelta::of(branch, true)
        };
        assert_eq!(
            units(&debt, &era_tag(old), ERA_FEE_UNIT),
            -1,
            "the original fee refund remains dependent on the unknown correction"
        );
        let (again, dated_again) = GovState::take_correction_positives(&mut before, 0)
            .unwrap()
            .unwrap();
        assert!(
            again.is_zero() && dated_again.is_zero(),
            "positive custody transferred only once"
        );
    }
}

#[tokio::test]
async fn restarted_unlanded_correction_revalidates_foreign_usage_before_reposting_and_refunding() {
    const FOREIGN_INPUT: u64 = 13;
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let first = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    first.attach_recovery_sink(journal.clone()).await.unwrap();
    let key = key("vk_correction_quarantined_not_landed", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let grant = first.try_admit(&cm, &key, "", now).unwrap();
    first.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&first, &key.id, MODEL, INITIAL_INPUT, now).await;
    journal
        .fail_after_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(first
        .adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .is_err());
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        0,
        "Intent acknowledgement failed before backend submission"
    );
    let original = journal
        .selected
        .lock()
        .unwrap()
        .iter()
        .find(|event| event.kind == RecoveryKind::Correction)
        .unwrap()
        .clone();
    let count = journal.selected.lock().unwrap().len();
    let held = first
        .hold_foreign_correction_recovery(original.operation_id)
        .unwrap();
    assert!(held.is_some());
    assert!(
        first
            .adjust_usage_async(&cm, &correction(&key, &delta(), now))
            .await
            .is_err(),
        "the retained adoption guard prevents the real correction sender from restarting"
    );
    assert_eq!(journal.selected.lock().unwrap().len(), count);
    drop(held);
    let adoption = RecoveryResolution {
        operation_id: original.operation_id,
        body_fingerprint: original.body_fingerprint,
        expected_revision: original.revision,
        verdict: RecoveryVerdict::NotLanded,
        sender_quiesced: true,
        backend_quiesced: true,
        actor: "adopter".into(),
        reason: "foreign sender retired and backend checked".into(),
    };
    let staged = GovState::stage_foreign_correction_verdict(&original, &adoption).unwrap();
    assert_eq!(staged.len(), 2);
    assert_eq!(
        (staged[0].state, staged[1].state),
        (
            RecoveryState::LandedUnknown,
            RecoveryState::VerdictNotLanded
        )
    );
    assert!(staged
        .iter()
        .all(|event| event.body_fingerprint == original.body_fingerprint
            && event.first_sent_at_ms == original.first_sent_at_ms));
    let repeated = GovState::stage_foreign_correction_verdict(
        &staged[1],
        &RecoveryResolution {
            expected_revision: staged[1].revision,
            actor: "another adopter".into(),
            ..adoption
        },
    )
    .unwrap();
    assert_eq!(
        repeated[0].payload, staged[1].payload,
        "handover does not replace the original verdict's audit provenance"
    );
    assert_eq!(
        journal.selected.lock().unwrap().len(),
        count,
        "foreign staging performs no Store I/O"
    );
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        0
    );
    drop(grant);
    drop(first);
    journal
        .fail_after_write
        .store(false, std::sync::atomic::Ordering::SeqCst);
    store
        .ledger()
        .add_usage(
            &key.id,
            0,
            &UsageDelta {
                requests: 1,
                billable_requests: 1,
                lanes: vec![busbar_contract::records::LaneTokensDelta {
                    scale: 0,
                    lane: MODEL.into(),
                    usage_units: BTreeMap::from([(
                        busbar_contract::test_units::UNIT_INPUT.into(),
                        i128::from(FOREIGN_INPUT),
                    )]),
                }],
            },
        )
        .await
        .unwrap();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    gov.hydrate_budgets_async(&cm, now).await.unwrap();
    assert_eq!(
        gov.usage_for_async(&cm, &key.id, now)
            .await
            .unwrap()
            .unwrap()
            .unit_count("tokens")
            .whole_for_test(),
        FOREIGN_INPUT,
        "fresh Store counts remain authoritative while old branches are quarantined separately"
    );
    gov.flush_budgets().await;
    assert_eq!(
        gov.recovery_event(original.operation_id).unwrap().state,
        RecoveryState::LandedUnknown
    );
    let fresh_grant = gov.try_admit(&cm, &key, "", now).unwrap();
    gov.record_usage(&cm, &key, "", MODEL, &toks(CONCURRENT_INPUT, 0), now);
    gov.flush_budgets().await;
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .billable_requests,
        2,
        "the new runtime records its own positive fee while the old correction is quarantined"
    );
    gov.refund_charge(fresh_grant.charge());
    gov.flush_budgets().await;
    let fresh = store.ledger().get_usage(&key.id, 0).await.unwrap();
    assert_eq!(
        (input(&fresh), fresh.billable_requests),
        (FOREIGN_INPUT + CONCURRENT_INPUT, 2),
        "fresh positives post and their refund waits while the segment has quarantined positive custody"
    );
    let selected = gov.recovery_event(original.operation_id).unwrap();
    let resolution = RecoveryResolution {
        operation_id: selected.operation_id,
        body_fingerprint: selected.body_fingerprint,
        expected_revision: selected.revision,
        verdict: RecoveryVerdict::NotLanded,
        sender_quiesced: false,
        backend_quiesced: true,
        actor: "operator".into(),
        reason: "all senders retired; backend confirms no original write".into(),
    };
    let count = journal.selected.lock().unwrap().len();
    assert!(gov
        .recovery()
        .resolve(&cm, resolution.clone())
        .await
        .is_err());
    assert_eq!(
        journal.selected.lock().unwrap().len(),
        count,
        "missing attestation causes no persisted verdict or effect"
    );
    let resolution = RecoveryResolution {
        sender_quiesced: true,
        ..resolution
    };
    gov.recovery()
        .resolve(&cm, resolution.clone())
        .await
        .unwrap();
    let after = store.ledger().get_usage(&key.id, 0).await.unwrap();
    assert_eq!(
        (input(&after), after.requests, after.billable_requests),
        (CORRECTED_INPUT + FOREIGN_INPUT + CONCURRENT_INPUT, 3, 2)
    );
    assert_eq!(
        gov.usage_for_async(&cm, &key.id, now)
            .await
            .unwrap()
            .unwrap()
            .unit_count("tokens")
            .whole_for_test(),
        CORRECTED_INPUT + FOREIGN_INPUT + CONCURRENT_INPUT
    );
    let events = journal.selected.lock().unwrap().clone();
    assert!(events
        .iter()
        .filter(|event| event.operation_id == original.operation_id)
        .all(|event| event.body_fingerprint == original.body_fingerprint));
    let successor = events
        .iter()
        .find(|event| {
            event.kind == RecoveryKind::Correction
                && event.operation_id != original.operation_id
                && event.revision == 0
        })
        .unwrap();
    let payload: json::Value = json::parse_value(&successor.payload).unwrap();
    let request = busbar_contract::records::correction::Request::decode(
        &json::to_vec(&payload["request"]).unwrap(),
    )
    .unwrap();
    let row = request
        .usage
        .iter()
        .find(|row| row.address.bucket_id == key.id)
        .unwrap();
    assert_eq!(
        (input(&row.expected), input(&row.replacement)),
        (
            INITIAL_INPUT + FOREIGN_INPUT + CONCURRENT_INPUT,
            CORRECTED_INPUT + FOREIGN_INPUT + CONCURRENT_INPUT
        ),
        "fresh conditional basis preserves other writers instead of replaying the old replacement"
    );
    assert_ne!(request.op_id.0, original.operation_id);
    let count = events.len();
    gov.recovery().resolve(&cm, resolution).await.unwrap();
    assert_eq!(store.ledger().get_usage(&key.id, 0).await.unwrap(), after);
    assert_eq!(
        journal.selected.lock().unwrap().len(),
        count,
        "repeating the audited verdict does not re-post it"
    );
}

#[tokio::test]
async fn restarted_landed_correction_keeps_foreign_basis_and_does_not_reapply_the_old_request() {
    let store = Arc::new(FlakyStore::new().await);
    let journal = Arc::new(Journal::default());
    let first = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    first.attach_recovery_sink(journal.clone()).await.unwrap();
    let key = key("vk_correction_quarantined_landed", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    first.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&first, &key.id, MODEL, INITIAL_INPUT, now).await;
    store
        .lose_correction_reply
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(first
        .adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .is_err());
    let original = journal
        .selected
        .lock()
        .unwrap()
        .iter()
        .find(|event| event.kind == RecoveryKind::Correction)
        .unwrap()
        .clone();
    drop(first);
    store
        .inner
        .ledger()
        .add_usage(
            &key.id,
            0,
            &UsageDelta {
                lanes: vec![busbar_contract::records::LaneTokensDelta {
                    scale: 0,
                    lane: MODEL.into(),
                    usage_units: BTreeMap::from([(
                        busbar_contract::test_units::UNIT_INPUT.into(),
                        i128::from(CONCURRENT_INPUT),
                    )]),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal).await.unwrap();
    gov.hydrate_budgets_async(&cm, now).await.unwrap();
    gov.flush_budgets().await;
    gov.record_usage(&cm, &key, "", MODEL, &toks(NEXT_WINDOW_INPUT, 0), now);
    let selected = gov.recovery_event(original.operation_id).unwrap();
    gov.recovery()
        .resolve(
            &cm,
            RecoveryResolution {
                operation_id: selected.operation_id,
                body_fingerprint: selected.body_fingerprint,
                expected_revision: selected.revision,
                verdict: RecoveryVerdict::Landed,
                sender_quiesced: true,
                backend_quiesced: true,
                actor: "operator".into(),
                reason: "all senders retired; original backend receipt checked".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.correction_calls.lock().unwrap().len(),
        1,
        "reboot and landed verdict never resubmit the expired/age-unknown conditional request"
    );
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT + CONCURRENT_INPUT
    );
    assert_eq!(
        gov.usage_for_async(&cm, &key.id, now)
            .await
            .unwrap()
            .unwrap()
            .unit_count("tokens")
            .whole_for_test(),
        CORRECTED_INPUT + CONCURRENT_INPUT + NEXT_WINDOW_INPUT
    );
}

#[tokio::test]
async fn a_known_correction_receipt_survives_a_lost_recovery_ack_without_backend_replay() {
    let store = Arc::new(FlakyStore::new().await);
    let journal = Arc::new(Journal::default());
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    let key = key("vk_correction_known_receipt", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    gov.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&gov, &key.id, MODEL, INITIAL_INPUT, now).await;
    let fail_receipt_ack = journal.clone();
    *store.before_add.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            fail_receipt_ack
                .fail_after_write
                .store(true, std::sync::atomic::Ordering::SeqCst);
        })
    }));
    let delta = delta();
    let adj = correction(&key, &delta, now);
    assert!(gov.adjust_usage_async(&cm, &adj).await.is_err());
    assert_eq!(
        input(&store.ledger().get_usage(&key.id, 0).await.unwrap()),
        CORRECTED_INPUT
    );
    assert_eq!(store.correction_calls.lock().unwrap().len(), 1);
    let selected = gov
        .selected_recovery_events()
        .into_iter()
        .find(|event| event.kind == RecoveryKind::Correction)
        .unwrap();
    let hold = gov
        .hold_foreign_correction_recovery(selected.operation_id)
        .unwrap();
    let count = journal.selected.lock().unwrap().len();
    assert!(
        gov.validate_foreign_correction_verdict(&RecoveryResolution {
            operation_id: selected.operation_id,
            body_fingerprint: selected.body_fingerprint,
            expected_revision: selected.revision,
            verdict: RecoveryVerdict::NotLanded,
            sender_quiesced: true,
            backend_quiesced: true,
            actor: "adopter".into(),
            reason: "incorrect not-landed choice".into(),
        })
        .is_err(),
        "a definitive host receipt cannot be replaced by an operator's opposite verdict"
    );
    assert_eq!(journal.selected.lock().unwrap().len(), count);
    drop(hold);
    store.set_down(true);
    journal
        .fail_after_write
        .store(false, std::sync::atomic::Ordering::SeqCst);
    gov.adjust_usage_async(&cm, &adj).await.unwrap().unwrap();
    assert_eq!(
        store.correction_calls.lock().unwrap().len(),
        1,
        "the definitive backend decision is retained while its immutable recovery event is retried"
    );
    assert_eq!(
        journal.selected.lock().unwrap().last().unwrap().state,
        RecoveryState::Settled
    );
}

#[tokio::test]
async fn checkpointed_common_positive_survives_lost_handoff_ack_and_posts_once_before_verdict() {
    const FOREIGN_INPUT: u64 = 13;
    let faulting = Arc::new(FlakyStore::new().await);
    let journal = Arc::new(Journal::default());
    let first = Arc::new(
        GovState::new_with_core(faulting.core(), None, None)
            .await
            .unwrap(),
    );
    first.attach_recovery_sink(journal.clone()).await.unwrap();
    let key = key("vk_correction_checkpointed_common", None);
    faulting.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let grant = first.try_admit(&cm, &key, "", now).unwrap();
    first.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT, 0), now);
    metered(&first, &key.id, MODEL, INITIAL_INPUT, now).await;
    let (mutator, mutated_key, refund) = (first.clone(), key.clone(), grant.charge().clone());
    *faulting.before_add.lock().unwrap() = Some(Box::new(move || {
        Box::pin(async move {
            mutator.record_usage(
                &model(&[]),
                &mutated_key,
                "",
                MODEL,
                &toks(CONCURRENT_INPUT, 0),
                now,
            );
            mutator.refund_charge(&refund);
        })
    }));
    faulting
        .lose_correction_reply
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(first
        .adjust_usage_async(&cm, &correction(&key, &delta(), now))
        .await
        .is_err());
    assert_eq!(faulting.correction_calls.lock().unwrap().len(), 1);
    let original = journal
        .selected
        .lock()
        .unwrap()
        .iter()
        .find(|event| event.kind == RecoveryKind::Correction)
        .unwrap()
        .clone();
    drop(grant);
    drop(first);

    let backend = faulting.inner.clone();
    drop(faulting);
    backend
        .ledger()
        .add_usage(
            &key.id,
            0,
            &UsageDelta {
                lanes: vec![busbar_contract::records::LaneTokensDelta {
                    scale: 0,
                    lane: MODEL.into(),
                    usage_units: BTreeMap::from([(
                        busbar_contract::test_units::UNIT_INPUT.into(),
                        i128::from(FOREIGN_INPUT),
                    )]),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let second = GovState::new_with_core(backend.core(), None, None)
        .await
        .unwrap();
    second.attach_recovery_sink(journal.clone()).await.unwrap();
    second.hydrate_budgets_async(&cm, now).await.unwrap();
    let hydrated = CORRECTED_INPUT + FOREIGN_INPUT;
    assert_eq!(
        second
            .usage_for_async(&cm, &key.id, now)
            .await
            .unwrap()
            .unwrap()
            .unit_count("tokens")
            .whole_for_test(),
        hydrated
    );
    second.flush_budgets().await;
    journal
        .fail_after_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(second.resume_correction_verdicts(&cm).await.is_err());
    assert_eq!(
        input(&backend.ledger().get_usage(&key.id, 0).await.unwrap()),
        hydrated,
        "the common child cannot send before its exact parent checkpoint is confirmed"
    );
    let checkpoint = journal.selected.lock().unwrap().last().unwrap().clone();
    let payload: json::Value = json::parse_value(&checkpoint.payload).unwrap();
    let child_id: [u8; 16] = json::from_value(&payload["handoffs"][0]["operation_id"]).unwrap();
    assert_eq!(payload["targets"][0]["accepted"]["billable_requests"], 0);
    assert_eq!(
        payload["targets"][0]["accepted"]["flushed_billable_requests"], 1,
        "dependent negative fee custody is not released with the common positive"
    );
    assert!(!journal
        .selected
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.operation_id == child_id));
    drop(second);
    journal
        .fail_after_write
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let third = GovState::new_with_core(backend.core(), None, None)
        .await
        .unwrap();
    third.attach_recovery_sink(journal.clone()).await.unwrap();
    third.hydrate_budgets_async(&cm, now).await.unwrap();
    third.resume_correction_verdicts(&cm).await.unwrap();
    let row = backend.ledger().get_usage(&key.id, 0).await.unwrap();
    assert_eq!(
        (input(&row), row.billable_requests),
        (hydrated + CONCURRENT_INPUT, 1)
    );
    assert_eq!(
        third
            .usage_for_async(&cm, &key.id, now)
            .await
            .unwrap()
            .unwrap()
            .unit_count("tokens")
            .whole_for_test(),
        hydrated,
        "posting common raw work never installs the old whole before/accepted aggregates into hydrated RAM"
    );
    assert_eq!(
        third.recovery_event(original.operation_id).unwrap().state,
        RecoveryState::LandedUnknown
    );
    assert_eq!(
        third.recovery_event(child_id).unwrap().state,
        RecoveryState::Settled
    );
    assert_eq!(
        third
            .quarantined_correction_negative_capacity(&key.id, 0)
            .unwrap()
            .0
            .billable_requests,
        0,
        "the fee negative already selected in the accepted branch consumes its original positive exposure"
    );
    third.resume_correction_verdicts(&cm).await.unwrap();
    assert_eq!(backend.ledger().get_usage(&key.id, 0).await.unwrap(), row);
    assert_eq!(
        journal
            .selected
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.operation_id == child_id && event.revision == 0)
            .count(),
        1,
        "lost checkpoint acknowledgement and restart reuse the same authorized child"
    );
}

#[tokio::test]
async fn independent_entry_refund_posts_while_only_the_matching_entry_negative_is_quarantined() {
    use busbar_kernel_ledger::cost::{plane_fee_lane, PER_SESSION};
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let first = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    first.attach_recovery_sink(journal.clone()).await.unwrap();
    let key = key("vk_correction_per_entry_negative_capacity", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let lane = plane_fee_lane("tcp");
    let entry_a = RawRateEra::entry(0, EntryId([81; 12]));
    let entry_b = RawRateEra::entry(0, EntryId([82; 12]));
    let one = BTreeMap::from([(PER_SESSION.to_string(), 1)]);
    first.record_usage_served_in_era(&cm, &key, "", &lane, None, &one, now, entry_b);
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: key.id.clone(),
            bucket: super::super::metering_bucket(now),
            lane: lane.clone(),
            provider: String::new(),
            requests: 0,
            billable_requests: 0,
            key_group_at_use: String::new(),
            pricing_version: entry_b.entry_id.unwrap().metering_version(),
            priced_from_ms: 0,
            usage_units: one
                .iter()
                .map(|(unit, count)| (unit.clone(), i128::from(*count)))
                .collect(),
        })
        .await
        .unwrap();
    let increase = BTreeMap::from([(PER_SESSION.to_string(), 1)]);
    journal
        .fail_after_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(first
        .adjust_usage_async(
            &cm,
            &super::super::Adjustment {
                key_id: &key.id,
                set: "",
                lane: &lane,
                entry_era: 0,
                entry_id: entry_b.entry_id,
                rate_card_epoch_ms: now * 1_000,
                delta: &increase,
                now,
            }
        )
        .await
        .is_err());
    let original = journal
        .selected
        .lock()
        .unwrap()
        .iter()
        .find(|event| event.kind == RecoveryKind::Correction)
        .unwrap()
        .clone();
    drop(first);
    journal
        .fail_after_write
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    gov.hydrate_budgets_async(&cm, now).await.unwrap();
    gov.resume_correction_verdicts(&cm).await.unwrap();
    let count = |row: &UsageLedger, model: &str| {
        row.lanes
            .iter()
            .find(|row| row.lane == model)
            .map(|row| {
                Count::from_stored(
                    row.usage_units.get(PER_SESSION).copied().unwrap_or(0),
                    row.scale,
                )
                .unwrap()
                .whole_for_test()
            })
            .unwrap_or(0)
    };
    let exact_count = |debt: &ExactUsageDelta, model: &str| {
        let micros = debt
            .lanes
            .iter()
            .find(|row| row.lane == model)
            .and_then(|row| row.usage_units.get(PER_SESSION))
            .copied()
            .unwrap_or(0);
        assert_eq!(micros % 1_000_000, 0);
        micros / 1_000_000
    };
    let (_, capacity) = gov
        .quarantined_correction_negative_capacity(&key.id, 0)
        .unwrap();
    assert_eq!(
        exact_count(&capacity, &cohort_lane(BudgetEra::at(entry_b, now), &lane)),
        2
    );
    assert_eq!(
        exact_count(&capacity, &cohort_lane(BudgetEra::at(entry_a, now), &lane)),
        0,
        "distinct entries sharing a start never grant each other dependency capacity"
    );

    gov.record_usage_served_in_era(&cm, &key, "", &lane, None, &one, now, entry_a);
    gov.flush_budgets().await;
    assert_eq!(
        count(
            &store
                .ledger()
                .get_usage(&era_bucket(&key.id), 0)
                .await
                .unwrap(),
            &cohort_lane(BudgetEra::at(entry_a, now), &lane)
        ),
        1
    );
    gov.refund_fee_unit_in_era(&cm, &key, &lane, now, PER_SESSION, Some(entry_a));
    gov.flush_budgets().await;
    gov.flush_budgets().await;
    assert_eq!(
        count(&store.ledger().get_usage(&key.id, 0).await.unwrap(), &lane),
        0
    );
    assert_eq!(
        count(
            &store
                .ledger()
                .get_usage(&era_bucket(&key.id), 0)
                .await
                .unwrap(),
            &cohort_lane(BudgetEra::at(entry_a, now), &lane)
        ),
        0,
        "independent era-A negative reaches the actual Store while era-B stays quarantined"
    );
    let negative = UsageDelta {
        lanes: vec![busbar_contract::records::LaneTokensDelta {
            scale: 0,
            lane: lane.clone(),
            usage_units: BTreeMap::from([(PER_SESSION.to_string(), -1)]),
        }],
        ..Default::default()
    };
    let plain = ExactUsageDelta::from_signed(&negative);
    let dated = ExactUsageDelta::from_signed(&crate::off_path::governance::state::mod_dated_delta(
        &negative,
        BudgetEra::at(entry_b, now),
    ));
    let held = gov
        .capture_usage_recovery(
            &key.id,
            0,
            plain.clone(),
            dated.clone(),
            &Default::default(),
            crate::store::now_ms(),
        )
        .unwrap();
    assert!(
        held.child.is_none() && held.prerequisite.is_some(),
        "matching B negative transfers to its exact unknown owner"
    );
    let journal_len = journal.selected.lock().unwrap().len();
    assert!(
        gov.capture_usage_recovery(
            &key.id,
            0,
            plain,
            dated,
            &Default::default(),
            crate::store::now_ms()
        )
        .is_err(),
        "an unconfirmed immutable take cannot spend the same selected capacity twice"
    );
    assert_eq!(journal.selected.lock().unwrap().len(), journal_len);
    gov.drive_durable_usage_flight(&held).await.unwrap();
    let (_, capacity) = gov
        .quarantined_correction_negative_capacity(&key.id, 0)
        .unwrap();
    assert_eq!(
        exact_count(&capacity, &cohort_lane(BudgetEra::at(entry_b, now), &lane)),
        1,
        "confirmed absorbed custody reduces only the matching entry's capacity"
    );
    assert_eq!(
        gov.recovery_event(original.operation_id).unwrap().state,
        RecoveryState::LandedUnknown
    );
    drop(gov);
    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    restarted.attach_recovery_sink(journal).await.unwrap();
    restarted.hydrate_budgets_async(&cm, now).await.unwrap();
    assert_eq!(
        count(&store.ledger().get_usage(&key.id, 0).await.unwrap(), &lane),
        0,
        "the independent refund was durable before restart, not left in a RAM-only parked fold"
    );
    let (_, capacity) = restarted
        .quarantined_correction_negative_capacity(&key.id, 0)
        .unwrap();
    assert_eq!(
        exact_count(&capacity, &cohort_lane(BudgetEra::at(entry_b, now), &lane)),
        1
    );
}

#[tokio::test]
async fn exact_scale_six_adjustment_survives_store_readback() {
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_micro", None);
    store.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let era = RawRateEra::entry(0, EntryId([61; 12]));
    gov.record_usage_served_in_era(
        &cm,
        &key,
        "",
        MODEL,
        None,
        &toks(INITIAL_INPUT, 0),
        now,
        era,
    );
    metered_entry(store.core().as_ref(), &key, era, now).await;
    let delta = BTreeMap::from([(
        busbar_contract::test_units::UNIT_INPUT.into(),
        Count::parse("-0.000001").unwrap(),
    )]);
    let adj = super::super::Adjustment {
        key_id: &key.id,
        set: "",
        lane: MODEL,
        entry_era: 0,
        entry_id: era.entry_id,
        rate_card_epoch_ms: now * 1000,
        delta: &delta,
        now,
    };
    gov.adjust_usage_exact_async(&cm, &adj)
        .await
        .unwrap()
        .unwrap();
    let rows = store.ledger().get_usage(&key.id, 0).await.unwrap();
    let raw = rows.lanes.iter().find(|row| row.lane == MODEL).unwrap();
    assert_eq!(raw.scale, 6);
    assert_eq!(
        raw.usage_units[busbar_contract::test_units::UNIT_INPUT],
        i128::from(INITIAL_INPUT) * 1_000_000 - 1
    );
    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let adjustments = restarted
        .usage_adjustments_exact_async(super::super::metering_bucket(now))
        .await
        .unwrap();
    assert_eq!(
        adjustments[0].delta[busbar_contract::test_units::UNIT_INPUT],
        Count::parse("-0.000001").unwrap()
    );
}

type UsageReadHook =
    std::sync::Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// The actual store, except that every read of a usage row first runs a hook: a view that
/// nobody can confirm because it moves each time it is read.
struct ChurningBackend {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    on_usage_read: std::sync::Mutex<Option<UsageReadHook>>,
}
impl busbar_contract::persistence::PersistenceBackend for ChurningBackend {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            let hook = self.on_usage_read.lock().unwrap().clone();
            if let Some(hook) = hook {
                if request
                    .addresses
                    .iter()
                    .any(|address| address.key.first() == Some(&b'U'))
                {
                    hook().await;
                }
            }
            self.inner.read(request).await
        })
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
    fn commit(
        &self,
        prepared: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.inner.commit(prepared, key)
    }
}

#[tokio::test]
async fn a_capacity_refusal_on_rows_that_change_on_every_re_read_answers_the_retryable_conflict() {
    use busbar_contract::records::LaneTokensDelta;
    let backend = crate::real_store::native_backend().await;
    let writer = crate::real_store::core_over(backend.clone()).await;
    // Finish initial publication so the second facade over the same backend is not fenced.
    let initial = writer.first_start().unwrap();
    assert_eq!(
        initial.freeze(Vec::new()).await.unwrap(),
        crate::persistence::startup::Progress::Advanced
    );
    assert_eq!(
        initial.publish().await.unwrap(),
        crate::persistence::startup::Progress::Advanced
    );
    let churning = Arc::new(ChurningBackend {
        inner: backend,
        on_usage_read: std::sync::Mutex::new(None),
    });
    let core = crate::real_store::core_over(churning.clone()).await;
    let gov = GovState::new_with_core(core.clone(), None, None)
        .await
        .unwrap();
    let key = key("vk_correction_rejudge_bound", None);
    core.identity().put_key(&key).await.unwrap();
    let cm = model(&[]);
    let now = crate::store::now();
    let first = RawRateEra::entry(0, EntryId([7; 12]));
    let second = RawRateEra::entry(0, EntryId([8; 12]));
    gov.record_usage_served_in_era(
        &cm,
        &key,
        "",
        MODEL,
        None,
        &toks(INITIAL_INPUT, 0),
        now,
        first,
    );
    metered_entry(core.as_ref(), &key, first, now).await;
    metered_entry(core.as_ref(), &key, second, now).await;
    // Without the churn this is the real Unplaced refusal (see the sibling-era test above).
    let delta = delta();
    let mut adj = correction(&key, &delta, now);
    adj.entry_era = 0;
    adj.entry_id = second.entry_id;
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let moved = UsageDelta {
        lanes: vec![LaneTokensDelta {
            scale: 0,
            lane: "churn".into(),
            usage_units: BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.into(), 1)]),
        }],
        ..Default::default()
    };
    let hook: UsageReadHook = {
        let reads = reads.clone();
        let id = key.id.clone();
        Arc::new(move || {
            let (reads, writer, id, moved) =
                (reads.clone(), writer.clone(), id.clone(), moved.clone());
            Box::pin(async move {
                reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                writer.ledger().add_usage(&id, 0, &moved).await.unwrap();
                // Let the bound's timer run even while the loop under test never ends.
                tokio::task::yield_now().await;
            })
        })
    };
    *churning.on_usage_read.lock().unwrap() = Some(hook);
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        gov.adjust_usage_async(&cm, &adj),
    )
    .await
    .expect("the re-judge of a moving view must end at its bound, not loop");
    assert!(reads.load(std::sync::atomic::Ordering::SeqCst) > 0);
    match outcome {
        Err(error) => assert!(
            error.to_string().contains("usage correction unresolved"),
            "the retryable conflict, got {error}"
        ),
        Ok(answer) => panic!(
            "a view nobody could confirm must not be answered with a final refusal: {answer:?}"
        ),
    }
}
