// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::test_units::UNIT_INPUT;
use busbar_kernel::governance::{metering_bucket, SECS_PER_DAY, WINDOW_DAY};
use busbar_kernel_ledger::cost::RawRateEra;

const RAW_KEY: &str = "vk_raw_provenance";
const RAW_MODEL: &str = "m";
const RAW_PROVIDER: &str = "provider";
const RAW_COUNT: u64 = 100_000;
const OPENING_FEE: i64 = 5;
const FIRST_FEE: i64 = 7;
const SECOND_FEE: i64 = 11;
const TOTAL_CENTS: i64 = 83;
const OPEN_UNIT: &str = "bytes";
const OPEN_UNIT_MICROS: u64 = 2;

fn raw_cost(rate: f64, fee: i64) -> CostBasis {
    raw_cost_in(rate, fee, busbar_kernel::config::groups::LimitWindow::Day)
}

fn raw_cost_in(
    rate: f64,
    fee: i64,
    window: busbar_kernel::config::groups::LimitWindow,
) -> CostBasis {
    let mut groups = BTreeMap::new();
    groups.insert(
        "team".to_string(),
        busbar_kernel::config::GroupCfg {
            enabled: true,
            limits: vec![busbar_kernel::config::groups::LimitCfg {
                of: None,
                metric: busbar_kernel::config::groups::LimitMetric::Budget,
                amount: 1_000,
                per: Some(window),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    );
    let card = BTreeMap::from([(RAW_MODEL.to_string(), {
        // Every token class written, as a 1.5.5 entry pricing only its input became: output
        // and cache reads at 0, cache writes at the input rate.
        let input = busbar_kernel_ledger::cost::representable_nano_rate(rate)
            .expect("a whole number of nano-units");
        busbar_kernel::config::RateEntryCfg::of([
            (UNIT_INPUT, input),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, input),
            (OPEN_UNIT, OPEN_UNIT_MICROS * 1_000),
        ])
    })]);
    CostBasis::resolve_parts(Some(&card), fee, &groups)
}

fn raw_card(rate: f64, fee: i64) -> RateCard {
    RateCard::from_micro_rates(
        [
            (LaneClass::new(RAW_MODEL, UNIT_INPUT), rate),
            (
                LaneClass::new(RAW_MODEL, OPEN_UNIT),
                OPEN_UNIT_MICROS as f64,
            ),
        ],
        fee,
    )
}

fn confirm(holder: &Holder, at: u64, rate: f64, fee: i64, epoch: u64) -> RawRateEra {
    let mut pinned = holder.0.lock().unwrap();
    let mut history = History::clone(&pinned);
    history.append(PriceEntryDraft {
        effective_from: at,
        effective_until: None,
        rate_card: raw_card(rate, fee),
        appended_at: at,
        author: Author::Config {
            policy_epoch: epoch,
        },
    });
    let entry = history.entries().last().unwrap();
    let era = RawRateEra::entry(entry.effective_from(), entry.id());
    *pinned = Arc::new(history);
    era
}

fn accrue(
    gov: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    now: u64,
) -> busbar_kernel::governance::AdmitGrant {
    let grant = gov.try_admit(cost, key, "", now).unwrap();
    let units = input(RAW_COUNT);
    // As the served path posts a unit: its counts accrue (and are metered) under the provider and
    // era its metered request names, so the one row carries both.
    gov.record_usage_served_in_era(
        cost,
        key,
        "",
        RAW_MODEL,
        Some(RAW_PROVIDER),
        &units,
        now,
        grant.charge().raw_era(),
    );
    gov.record_lane_metering_in_era(
        key,
        RAW_MODEL,
        Some(RAW_PROVIDER),
        &units,
        now,
        grant.charge().raw_era(),
    );
    grant
}

#[tokio::test]
async fn exact_opening_and_same_timestamp_cards_survive_later_day_and_restart() {
    // The reads below name the fallback plane's sum `tokens`, which a plane image declares in
    // production: this case declares it (core derives no sum of its own).
    busbar_kernel::governance::units::install_fixture_plane_units();
    let (holder, _serial) = holder_opening(raw_card(1.0, OPENING_FEE)).await;
    holder.1.store(true, std::sync::atomic::Ordering::Relaxed);
    let store = real_store::core().await;
    // THE COLD PATH (DATEDRAW): this process's node commits every tail its appliers hand.
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), RAW_KEY).await;
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();

    let later = metering_bucket(busbar_kernel::store::now());
    let opening = raw_cost(1.0, OPENING_FEE);
    let opening_grant = accrue(&gov, &opening, &key, later);
    let opening_era = opening_grant.charge().raw_era();
    assert_eq!(opening_era.effective_from, 0);
    assert!(opening_era.entry_id.is_some());

    let shared_start = later.saturating_sub(SECS_PER_DAY) * 1_000;
    let first_era = confirm(holder, shared_start, 2.0, FIRST_FEE, 1);
    let first = raw_cost(2.0, FIRST_FEE);
    let first_grant = accrue(&gov, &first, &key, later);
    assert_eq!(first_grant.charge().raw_era(), first_era);
    assert_eq!(
        gov.usage_for_async(&first, &key.id, later)
            .await
            .unwrap()
            .unwrap()
            .spend_cents,
        42
    );

    let second_era = confirm(holder, shared_start, 3.0, SECOND_FEE, 2);
    let second = raw_cost(3.0, SECOND_FEE);
    accrue(&gov, &second, &key, later);
    assert_eq!(first_era.effective_from, second_era.effective_from);
    assert_ne!(first_era.entry_id, second_era.entry_id);
    let reads = async |gov: &GovState| {
        let key_read = gov
            .usage_for_async(&second, &key.id, later)
            .await
            .unwrap()
            .unwrap();
        let group = &second.groups()[0].buckets[0];
        let group_read = gov
            .derived_bucket_usage_async(&second, &group.bucket_id, WINDOW_DAY, true, later)
            .await
            .unwrap();
        assert_eq!(key_read, group_read);
        (
            key_read.unit_count("tokens"),
            key_read.requests,
            key_read.spend_cents,
        )
    };
    assert_eq!(
        reads(&gov).await,
        (busbar_contract::Count::from(3 * RAW_COUNT), 3, TOTAL_CENTS)
    );
    // THE COLD COMMIT (DATEDRAW): one money tick commits the three units' counts and metering
    // and the third admission's charge (its grant ended at once). The opening and first
    // admissions are still open: their charges are in memory only until their grants end
    // (net at end), below. The metering read and the corrections below read committed rows.
    node.commit(&gov).await;
    gov.refund_charge(opening_grant.charge());
    assert_eq!(
        reads(&gov).await,
        (
            busbar_contract::Count::from(3 * RAW_COUNT),
            3,
            TOTAL_CENTS - OPENING_FEE
        )
    );
    let rows = gov
        .metering_for_async(metering_bucket(later))
        .await
        .unwrap();
    assert_eq!(rows.len(), 3);
    for era in [opening_era, first_era, second_era] {
        let row = rows
            .iter()
            .find(|row| row.pricing_version == era.entry_id.unwrap().metering_version())
            .unwrap();
        assert_eq!(row.priced_from_ms, era.effective_from);
        assert_eq!(row.scale, busbar_contract::count::SCALE_MICRO_UNITS);
        assert_eq!(
            row.usage_units.get(UNIT_INPUT).copied().unwrap_or(0),
            busbar_contract::Count::from(RAW_COUNT).micros()
        );
        assert_eq!(row.requests, 1);
    }
    let delta = BTreeMap::from([(UNIT_INPUT.to_string(), -1)]);
    let ambiguous = busbar_kernel::governance::Adjustment {
        key_id: &key.id,
        set: "",
        lane: RAW_MODEL,
        entry_era: shared_start,
        entry_id: None,
        rate_card_epoch_ms: later * 1_000,
        delta: &delta,
        now: later,
    };
    let future_epoch_ms = busbar_kernel::store::now_ms() + SECS_PER_DAY * 1_000;
    let future = busbar_kernel::governance::Adjustment {
        rate_card_epoch_ms: future_epoch_ms,
        ..ambiguous
    };
    assert!(matches!(
        gov.adjust_usage_async(&second, &future).await.unwrap(),
        Err(busbar_kernel::governance::AdjustRefused::FutureEpoch { at, now })
            if at == future_epoch_ms && now < future_epoch_ms
    ));
    assert_eq!(
        reads(&gov).await,
        (
            busbar_contract::Count::from(3 * RAW_COUNT),
            3,
            TOTAL_CENTS - OPENING_FEE
        )
    );
    assert!(matches!(
        gov.adjust_usage_async(&second, &ambiguous).await.unwrap(),
        Err(busbar_kernel::governance::AdjustRefused::Preparation { reason })
            if reason.contains("multiple raw rate entries")
    ));
    assert_eq!(
        reads(&gov).await,
        (
            busbar_contract::Count::from(3 * RAW_COUNT),
            3,
            TOTAL_CENTS - OPENING_FEE
        )
    );
    // THE ADMISSIONS END before the restart (DATEDRAW): each grant reports its charge into a tail
    // at its end (net at end); the opening one's refund was handed when it ran. One money tick
    // commits both charges and the refund, so what the restart reads is durable.
    drop(opening_grant);
    drop(first_grant);
    node.commit(&gov).await;
    drop(gov);
    let restarted = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    assert_eq!(
        reads(&restarted).await,
        (
            busbar_contract::Count::from(3 * RAW_COUNT),
            3,
            TOTAL_CENTS - OPENING_FEE
        )
    );
    restarted
        .hydrate_node_budgets(&second, 9_001, later)
        .await
        .unwrap();
    assert_eq!(
        reads(&restarted).await,
        (
            busbar_contract::Count::from(3 * RAW_COUNT),
            3,
            TOTAL_CENTS - OPENING_FEE
        )
    );

    let legacy = team_key(store.as_ref(), "vk_legacy_zero").await;
    restarted.record_usage_served_in_era(
        &second,
        &legacy,
        "",
        RAW_MODEL,
        None,
        &input(RAW_COUNT),
        later,
        RawRateEra::legacy(0),
    );
    assert_eq!(
        restarted
            .usage_for_async(&second, &legacy.id, later)
            .await
            .unwrap()
            .unwrap()
            .spend_cents,
        30,
        "a newly recorded legacy-zero count keeps the actual arrival day"
    );
    let group = &second.groups()[0].buckets[0];
    assert_eq!(
        restarted
            .derived_bucket_usage_async(&second, &group.bucket_id, WINDOW_DAY, true, later)
            .await
            .unwrap()
            .spend_cents,
        TOTAL_CENTS - OPENING_FEE + 30
    );
    // THE COLD COMMIT (DATEDRAW): the legacy-zero count is committed before this process ends.
    node.commit(&restarted).await;
    drop(restarted);
    let mixed = GovState::new_with_core(store, None, None).await.unwrap();
    mixed
        .hydrate_node_budgets(&second, 9_001, later)
        .await
        .unwrap();
    assert_eq!(
        mixed
            .derived_bucket_usage_async(&second, &group.bucket_id, WINDOW_DAY, true, later)
            .await
            .unwrap()
            .spend_cents,
        TOTAL_CENTS - OPENING_FEE + 30
    );
    assert_eq!(
        mixed
            .usage_for_async(&second, &legacy.id, later)
            .await
            .unwrap()
            .unwrap()
            .spend_cents,
        30,
        "a newly recorded legacy-zero count keeps the actual arrival day"
    );
}

#[tokio::test]
async fn day_amendment_reprices_only_the_matching_part_of_month_and_lifetime_budgets() {
    // The usage reads name the fallback plane's sum `tokens`: declared here, as a plane image would.
    busbar_kernel::governance::units::install_fixture_plane_units();
    use busbar_kernel::config::groups::LimitWindow;
    use busbar_kernel::governance::WINDOW_MONTH;

    let (holder, _serial) = holder_opening(raw_card(1.0, OPENING_FEE)).await;
    holder.1.store(true, std::sync::atomic::Ordering::Relaxed);
    let store = real_store::core().await;
    // THE COLD PATH (DATEDRAW): this process's node commits every tail its appliers hand.
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), "vk_day_amendment").await;
    let cost = raw_cost_in(1.0, OPENING_FEE, LimitWindow::Month);
    let group = &cost.groups()[0].buckets[0];
    let first = metering_bucket(1_700_000_000);
    let second = first + SECS_PER_DAY;
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let first_grant = accrue(&gov, &cost, &key, first);
    let second_grant = accrue(&gov, &cost, &key, second);
    assert_eq!(
        first_grant.charge().raw_era(),
        second_grant.charge().raw_era()
    );
    let assert_spend = async |gov: &GovState, cents| {
        let key_view = gov
            .usage_for_async(&cost, &key.id, second)
            .await
            .unwrap()
            .unwrap();
        let month = gov
            .derived_bucket_usage_async(&cost, &group.bucket_id, WINDOW_MONTH, true, second)
            .await
            .unwrap();
        assert_eq!(key_view, month);
        assert_eq!(key_view.requests, 2);
        assert_eq!(
            key_view.unit_count("tokens"),
            busbar_contract::Count::from(2 * RAW_COUNT)
        );
        assert_eq!(key_view.spend_cents, cents);
    };
    assert_spend(&gov, 30).await;
    let amendment = {
        let mut held = holder.0.lock().unwrap();
        let history = Arc::make_mut(&mut *held);
        history.append(PriceEntryDraft {
            effective_from: second * 1_000,
            effective_until: Some((second + SECS_PER_DAY) * 1_000),
            rate_card: raw_card(2.0, 9),
            appended_at: (second + SECS_PER_DAY + 1) * 1_000,
            author: Author::Amend {
                reason_hash: [7; 32],
            },
        });
        history.entries().last().unwrap().key()
    };
    assert_spend(&gov, 44).await;
    gov.refund_charge(first_grant.charge());
    drop(first_grant);
    drop(second_grant);
    // THE COLD COMMIT (DATEDRAW): both admissions ended above (each grant reported its charge
    // into a tail at its end, net at end; the first one's refund was handed when it ran), and
    // one money tick commits them with both days' counts, so the restart below reads them.
    node.commit(&gov).await;
    assert_spend(&gov, 39).await;
    drop(gov);

    let restarted = GovState::new_with_core(store, None, None).await.unwrap();
    assert_spend(&restarted, 39).await;
    restarted
        .hydrate_node_budgets(&cost, 9_001, second)
        .await
        .unwrap();
    assert_spend(&restarted, 39).await;
    {
        let mut held = holder.0.lock().unwrap();
        assert!(Arc::make_mut(&mut *held).void(&amendment));
    }
    assert_spend(&restarted, 25).await;
}

#[tokio::test]
async fn malformed_versioned_budget_provenance_refuses_instead_of_repricing_as_legacy() {
    use busbar_contract::records::{LaneTokens, UsageLedger};
    let (_holder, _serial) = holder_opening(raw_card(1.0, 0)).await;
    let store = real_store::core().await;
    let key = team_key(store.as_ref(), "vk_bad_raw_provenance").await;
    store
        .ledger()
        .put_usage(
            &key.id,
            0,
            &UsageLedger {
                lanes: vec![LaneTokens {
                    scale: 0,
                    lane: RAW_MODEL.into(),
                    usage_units: input(RAW_COUNT)
                        .into_iter()
                        .map(|(class, count)| (class, i128::from(count)))
                        .collect(),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let digest = busbar_contract::crypto::sha256(key.id.as_bytes());
    let dated_bucket = format!("e:{}", hex::encode(&digest[..16]));
    store
        .ledger()
        .put_usage(
            &dated_bucket,
            0,
            &UsageLedger {
                lanes: vec![LaneTokens {
                    scale: 0,
                    lane: "busbar.raw-era.v1:0:invalid\u{1f}m".into(),
                    usage_units: input(RAW_COUNT)
                        .into_iter()
                        .map(|(class, count)| (class, i128::from(count)))
                        .collect(),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let gov = GovState::new_with_core(store, None, None).await.unwrap();
    let cost = raw_cost(1.0, 0);
    let error = gov
        .usage_for_async(&cost, &key.id, busbar_kernel::store::now())
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("malformed versioned raw rate provenance"));
    assert!(gov
        .hydrate_node_budgets(&cost, 9_001, busbar_kernel::store::now())
        .await
        .is_err());
}

#[tokio::test]
async fn open_route_cancel_and_session_cleanup_keep_the_admissions_original_entry() {
    // The usage read names the fallback plane's sum `tokens`: declared here, as a plane image would.
    busbar_kernel::governance::units::install_fixture_plane_units();
    use busbar_contract::caps::{CallId, OriginKind, ReasonCode};
    use busbar_contract::measurement::UnitCount;
    use busbar_contract::measurement::UNITS_REPORTED;
    use busbar_contract::plane::codes::CANCEL_OK_PARTIAL;
    use busbar_contract::UnitKey;
    use busbar_kernel::plane_driver::{
        CancelBill, EndPost, FeeRefund, MoneySeam, PlaneMoney, UnitMoney,
    };
    use busbar_kernel::registry::Generation;
    use busbar_kernel::teller::{Ended, UnitCtx};
    struct Post;
    impl EndPost for Post {
        fn post(&self, _: &UnitCtx, _: Ended) {}
    }
    let context = |key| UnitCtx {
        call: CallId::UNBOUND,
        key: UnitKey::new(key),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    };
    const INPUT_INDEX: u32 = 0;
    let reported = [UnitCount {
        class: INPUT_INDEX,
        source: UNITS_REPORTED,
        amount: RAW_COUNT,
    }];
    let (holder, _serial) = holder_opening(raw_card(1.0, OPENING_FEE)).await;
    holder.1.store(true, std::sync::atomic::Ordering::Relaxed);
    let store = real_store::core().await;
    // THE COLD PATH (DATEDRAW): this process's node commits every tail its appliers hand.
    let mut node = cold::Node::open(&store).await;
    let key = Arc::new(team_key(store.as_ref(), "vk_open_raw_provenance").await);
    let gov = Arc::new(
        GovState::new_with_core(store.clone(), None, None)
            .await
            .unwrap(),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Post));
    let old_cost = Arc::new(raw_cost(1.0, OPENING_FEE));
    let arrived = metering_bucket(busbar_kernel::store::now()) + SECS_PER_DAY;
    let mut original = None;
    for unit in 1..=3 {
        let grant = gov.try_admit(&old_cost, &key, "", arrived).unwrap();
        original = Some(grant.charge().raw_era());
        money.open(
            UnitKey::new(unit),
            UnitMoney {
                key: key.clone(),
                cost: old_cost.clone(),
                member_set: Default::default(),
                lane: RAW_MODEL.into(),
                classes: Arc::from(vec![UNIT_INPUT.to_string()]),
                arrived,
                fee: FeeRefund::CallerStatus,
                charge: grant.charge().clone(),
            },
        );
        money.served(&context(unit), RAW_MODEL, RAW_PROVIDER);
        money.checkpoint(&context(unit), &reported);
    }
    money.session_opened(&context(3)).unwrap();
    let current_era = confirm(
        holder,
        busbar_kernel::store::now_ms().saturating_sub(1),
        3.0,
        SECOND_FEE,
        1,
    );
    let current = raw_cost(3.0, SECOND_FEE);
    money.settle_end(UnitKey::new(1), u32::from(http::StatusCode::OK.as_u16()));
    money.cancelled(
        &context(2),
        &CancelBill {
            cause: ReasonCode::ClientGone,
            disposition: CANCEL_OK_PARTIAL,
            far_end_answered: true,
            streamed: true,
            billed: vec![(INPUT_INDEX, RAW_COUNT.into())],
            unread: None,
        },
    );
    money.settle_end(
        UnitKey::new(2),
        u32::from(http::StatusCode::SERVICE_UNAVAILABLE.as_u16()),
    );
    money.session_ended(&context(3));
    money.session_ended(&context(3));
    money.settle_end(UnitKey::new(3), u32::from(http::StatusCode::OK.as_u16()));
    accrue(&gov, &current, &key, arrived);
    assert_eq!(money.open_units(), 0);
    let usage = gov
        .usage_for_async(&current, &key.id, arrived)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            usage.unit_count("tokens"),
            usage.requests,
            usage.spend_cents
        ),
        (busbar_contract::Count::from(4 * RAW_COUNT), 4, 81)
    );
    // THE COLD COMMIT (DATEDRAW): every unit has ended (none open) and every admission's grant
    // ended with its loop turn (its charge reported into a tail at its end, net at end), so one
    // money tick commits all of it. The metering read is the one reader over committed rows.
    node.commit(&gov).await;
    let rows = gov
        .metering_for_async(metering_bucket(arrived))
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (era, requests) in [(original.unwrap(), 3), (current_era, 1)] {
        let row = rows
            .iter()
            .find(|row| row.pricing_version == era.entry_id.unwrap().metering_version())
            .unwrap();
        assert_eq!(row.requests, requests);
        assert_eq!(row.scale, busbar_contract::count::SCALE_MICRO_UNITS);
        assert_eq!(
            row.usage_units.get(UNIT_INPUT).copied().unwrap_or(0),
            busbar_contract::Count::from(requests * RAW_COUNT).micros()
        );
    }
    // DATEDRAW (added): the committed spend is the spend the live cells answered. A restarted
    // process reads it from the store, then from the cells it hydrates: each unit still priced
    // in its admission's original entry, the refunded fee still refunded.
    drop(money);
    drop(gov);
    let restarted = GovState::new_with_core(store, None, None).await.unwrap();
    let read = async |gov: &GovState| {
        let usage = gov
            .usage_for_async(&current, &key.id, arrived)
            .await
            .unwrap()
            .unwrap();
        (
            usage.unit_count("tokens"),
            usage.requests,
            usage.spend_cents,
        )
    };
    assert_eq!(
        read(&restarted).await,
        (busbar_contract::Count::from(4 * RAW_COUNT), 4, 81)
    );
    restarted
        .hydrate_node_budgets(&current, cold::RESTARTED, arrived)
        .await
        .unwrap();
    assert_eq!(
        read(&restarted).await,
        (busbar_contract::Count::from(4 * RAW_COUNT), 4, 81)
    );
}

#[tokio::test]
async fn scoped_pool_and_ancestor_buckets_keep_exact_raw_counts_and_partial_corrections() {
    // The usage reads name the fallback plane's sum `tokens`: declared here, as a plane image would.
    busbar_kernel::governance::units::install_fixture_plane_units();
    // Core's member set table is the plane's whose root term is `pools` (kind `pool`).
    busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    use busbar_contract::records::ScopeRef;
    use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
    const POOL: &str = "raw-pool";
    const OTHER_POOL: &str = "other-pool";
    const ANCESTOR: &str = "raw-ancestor";
    const CORRECTED_COUNT: u64 = 90_000;
    const OPEN_COUNT: u64 = 10_000;
    let (holder, _serial) = holder_opening(raw_card(1.0, OPENING_FEE)).await;
    holder.1.store(true, std::sync::atomic::Ordering::Relaxed);
    let limit = |pool: Option<&str>| LimitCfg {
        of: None,
        metric: LimitMetric::Budget,
        amount: 1_000,
        per: Some(LimitWindow::Day),
        scope: pool.map(|value| ScopeRef::of("pool", value)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    let groups = BTreeMap::from([
        (
            "team".to_string(),
            GroupCfg {
                enabled: true,
                parent: Some(ANCESTOR.to_string()),
                limits: vec![limit(Some(POOL)), limit(Some(OTHER_POOL))],
                ..Default::default()
            },
        ),
        (
            ANCESTOR.to_string(),
            GroupCfg {
                enabled: true,
                limits: vec![limit(None)],
                ..Default::default()
            },
        ),
    ]);
    let old = raw_cost(1.0, OPENING_FEE).with_groups(&groups);
    let store = real_store::core().await;
    // THE COLD PATH (DATEDRAW): this process's node commits every tail its appliers hand, and is
    // the live node the correction below writes its rows as.
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), "vk_scoped_raw_identity").await;
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let now = busbar_kernel::store::now();
    let charged = gov.try_admit(&old, &key, POOL, now).unwrap();
    let era = charged.charge().raw_era();
    let units = BTreeMap::from([
        (UNIT_INPUT.to_string(), RAW_COUNT),
        (OPEN_UNIT.to_string(), OPEN_COUNT),
    ]);
    gov.record_usage_served_in_era(
        &old,
        &key,
        POOL,
        RAW_MODEL,
        Some(RAW_PROVIDER),
        &units,
        now,
        era,
    );
    gov.record_lane_metering_in_era(&key, RAW_MODEL, Some(RAW_PROVIDER), &units, now, era);
    // THE COLD COMMIT (DATEDRAW): one money tick commits the unit's counts and metering. The
    // admission is still open (its charge in memory until its grant ends, net at end). The
    // metering read is the one reader over committed rows, and the correction below debits
    // committed counts (a debit leaning on counts still in memory waits for their commit).
    node.commit(&gov).await;
    confirm(
        holder,
        busbar_kernel::store::now_ms().saturating_sub(1),
        3.0,
        SECOND_FEE,
        1,
    );
    let current = raw_cost(3.0, SECOND_FEE).with_groups(&groups);
    let metered = gov.metering_for_async(metering_bucket(now)).await.unwrap();
    assert_eq!(metered.len(), 1);
    assert_eq!(metered[0].scale, busbar_contract::count::SCALE_MICRO_UNITS);
    assert_eq!(
        metered[0].usage_units.get(OPEN_UNIT),
        Some(&busbar_contract::Count::from(OPEN_COUNT).micros())
    );
    assert_eq!(
        metered[0].pricing_version,
        era.entry_id.unwrap().metering_version()
    );
    let delta = BTreeMap::from([
        (UNIT_INPUT.to_string(), -10_000),
        (OPEN_UNIT.to_string(), -(OPEN_COUNT as i64)),
    ]);
    gov.adjust_usage_async(
        &current,
        &busbar_kernel::governance::Adjustment {
            key_id: &key.id,
            set: POOL,
            lane: RAW_MODEL,
            entry_era: era.effective_from,
            entry_id: None,
            rate_card_epoch_ms: now * 1_000,
            delta: &delta,
            now,
        },
    )
    .await
    .unwrap()
    .unwrap();
    gov.refund_charge(charged.charge());
    for bucket in current.groups().iter().flat_map(|group| &group.buckets) {
        let other = bucket
            .scope
            .as_ref()
            .is_some_and(|scope| scope.value == OTHER_POOL);
        let read = gov
            .derived_bucket_usage_async(&current, &bucket.bucket_id, WINDOW_DAY, true, now)
            .await
            .unwrap();
        assert_eq!(
            (read.unit_count("tokens"), read.requests, read.spend_cents),
            if other {
                (busbar_contract::Count::ZERO, 0, 0)
            } else {
                (busbar_contract::Count::from(CORRECTED_COUNT), 1, 9)
            }
        );
    }
    let adjustment = gov
        .usage_adjustments_async(metering_bucket(now))
        .await
        .unwrap();
    assert_eq!(adjustment.len(), 1);
    assert_eq!(adjustment[0].entry_id, era.entry_id);
    assert_eq!(adjustment[0].era, era.effective_from);
    assert_eq!(adjustment[0].delta.get(UNIT_INPUT), Some(&-10_000));
    // THE ADMISSION ENDS before the restart (DATEDRAW): its grant reports its charge into a tail
    // at its end (net at end); its refund was handed when it ran. One money tick commits both,
    // so the restart reads the request and no fee. The correction is its own committed rows.
    drop(charged);
    node.commit(&gov).await;
    drop(gov);
    let restarted = GovState::new_with_core(store, None, None).await.unwrap();
    restarted
        .hydrate_node_budgets(&current, 9_001, now)
        .await
        .unwrap();
    let usage = restarted
        .usage_for_async(&current, &key.id, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            usage.unit_count("tokens"),
            usage.requests,
            usage.spend_cents
        ),
        (busbar_contract::Count::from(CORRECTED_COUNT), 1, 9)
    );
}
