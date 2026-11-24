// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UPG-H2: a unit that ends in a pool/kernel 503 before any member binds its lane is
//! checkpointed with `lane: ""` and no counts. That checkpoint must not leave an unnamed-lane
//! model row in any budget cell: such a row prices as `LaneUnpriced` and poisons the usage
//! read, `/metrics` and admission for the whole bucket (the key and every group in its chain).

use super::*;
use crate::governance::recovery::{tests::Journal, RecoveryKind};
use crate::governance::unit_checkpoint::{UnitCheckpoint, UnitTarget};
use busbar_contract::records::{LaneTokens, UsageLedger};

const MODEL: &str = "m";

/// Unnamed-lane model rows in a cell, including its unresolved correction branch.
fn laneless_rows(cell: &BudgetCell) -> usize {
    let own = cell.lanes.iter().filter(|m| m.lane.is_empty()).count();
    own + cell
        .correction
        .as_ref()
        .map_or(0, |branch| laneless_rows(&branch.accepted))
}

fn grouped_cost() -> CostBasis {
    model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Budget, 1_000, Some(LimitWindow::Day))],
            ),
        )],
        0,
        &[(MODEL, 1_000, 1_000)],
    )
}

fn targets(cm: &CostBasis, key: &VirtualKey, now: u64) -> Vec<UnitTarget> {
    cm.chain_for(key)
        .expect("the key's chain resolves")
        .iter()
        .map(|bucket| UnitTarget {
            bucket: bucket.bucket_id.to_string(),
            window: budget_window(bucket.window, now),
            group: bucket.group_name.map(str::to_string),
        })
        .collect()
}

/// The terminal checkpoint of a unit refused by the pool before any member was picked.
fn laneless_unit(cm: &CostBasis, key: &VirtualKey, now: u64, id: u8) -> UnitCheckpoint {
    UnitCheckpoint {
        id: [id; 16],
        revision: 0,
        unit: u64::from(id),
        principal: key.id.clone(),
        group: key.group.clone().unwrap_or_default(),
        arrived: now,
        lane: String::new(),
        provider: None,
        era_at: era_now(),
        era_entry: None,
        budget_by_arrival_day: true,
        units: BTreeMap::new(),
        targets: targets(cm, key, now),
        metered: false,
        ended: false,
        terminal: None,
        audit: Some(b"{}".to_vec().into()),
        measurement: None,
        unread: None,
        partitions: None,
    }
}

#[track_caller]
fn assert_no_laneless_rows(gov: &GovState, targets: &[UnitTarget], when: &str) {
    for target in targets {
        let map = gov.budget.read(&target.bucket);
        if let Some(cell) = map.get(target.bucket.as_str()) {
            assert_eq!(
                laneless_rows(cell),
                0,
                "{when}: bucket `{}` holds an unnamed-lane row",
                target.bucket
            );
        }
    }
}

#[track_caller]
fn assert_priced_at_zero(gov: &GovState, cm: &CostBasis, key: &VirtualKey, now: u64, when: &str) {
    let states = gov.budget_state(cm, key, now);
    assert!(!states.is_empty(), "{when}: the chain has budget states");
    for state in states {
        assert_eq!(
            state.spend_micros_at_current_rate, 0,
            "{when}: bucket `{}` must price (no LaneUnpriced) at zero spend",
            state.bucket_id
        );
    }
}

async fn attach(
    gov: &GovState,
    journal: &Arc<Journal>,
    sink: &Arc<crate::governance::unit_checkpoint_store::StoreUnitCheckpoints>,
) {
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    gov.attach_unit_checkpoint_sink(sink.clone()).await.unwrap();
    assert!(gov.unit_checkpoints_enabled());
}

#[tokio::test]
async fn a_laneless_failed_unit_leaves_no_unnamed_lane_row_and_the_group_keeps_serving() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let first_key = key("vk_laneless_first", Some("g"));
    let second_key = key("vk_laneless_second", Some("g"));
    store.identity().put_key(&first_key).await.unwrap();
    store.identity().put_key(&second_key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    let grant = gov
        .try_admit(&cm, &first_key, "", now)
        .expect("nothing spent yet");
    let unit = laneless_unit(&cm, &first_key, now, 0x42);
    let targets = unit.targets.clone();
    assert_eq!(
        targets.len(),
        2,
        "the key bucket and the group's day bucket"
    );

    // (a) the live terminal checkpoint.
    assert!(gov.finish_unit_checkpoint(unit.clone()));
    assert_no_laneless_rows(&gov, &targets, "after the terminal checkpoint");
    for target in &targets {
        let map = gov.budget.read(&target.bucket);
        let cell = map
            .get(target.bucket.as_str())
            .expect("the admission opened the cell");
        assert_eq!(cell.requests, 1, "the failed request is still counted");
    }
    assert_priced_at_zero(&gov, &cm, &first_key, now, "after the terminal checkpoint");
    let usage = gov
        .derived_bucket_usage_async(&cm, &first_key.id, WINDOW_TOTAL, true, now)
        .await
        .expect("the key's usage read prices");
    assert_eq!((usage.requests, usage.spend_cents), (1, 0));
    drop(grant);
    gov.try_admit(&cm, &second_key, "", now)
        .expect("another key in the group is not refused as exhausted");
    gov.try_admit(&cm, &first_key, "", now)
        .expect("the same key is not refused as exhausted");

    // (b) the recovery custody built from the same snapshot carries no usage row.
    let events = gov.unit_terminal_events(&unit).unwrap();
    assert!(
        events.iter().all(|event| event.kind != RecoveryKind::Usage),
        "a count-free unit hands no usage row to recovery custody"
    );
    gov.flush_unit_checkpoints().await.unwrap();
    assert!(sink.replay().await.unwrap().is_empty());
    assert_no_laneless_rows(&gov, &targets, "after the checkpoint flush");
    gov.flush_budgets().await;
    drop(gov);

    // (c) a restart reloads every cell from the same Store.
    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&restarted, &journal, &sink).await;
    restarted.hydrate_budgets_async(&cm, now).await.unwrap();
    assert_no_laneless_rows(&restarted, &targets, "after reload");
    assert_priced_at_zero(&restarted, &cm, &first_key, now, "after reload");
    restarted
        .try_admit(&cm, &second_key, "", now)
        .expect("the reloaded group admits");
}

#[tokio::test]
async fn a_correction_cut_and_its_custody_restore_leave_no_unnamed_lane_row() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_laneless_correction", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    let served = gov.try_admit(&cm, &key, "", now).unwrap();
    gov.record_usage(&cm, &key, "", MODEL, &toks(100, 0), now);
    metered(&gov, &key.id, MODEL, 100, now).await;
    drop(served);
    let failed = gov.try_admit(&cm, &key, "", now).unwrap();
    let unit = laneless_unit(&cm, &key, now, 0x43);
    let targets = unit.targets.clone();
    assert!(gov.finish_unit_checkpoint(unit));
    drop(failed);
    gov.flush_unit_checkpoints().await.unwrap();
    assert_no_laneless_rows(&gov, &targets, "before the correction");

    // (d) the correction cut, left in durable custody by a lost recovery acknowledgement.
    journal
        .fail_after_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let delta = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.into(), -60)]);
    let adjustment = crate::governance::Adjustment {
        key_id: &key.id,
        set: "",
        lane: MODEL,
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let _ = gov.adjust_usage_async(&cm, &adjustment).await;
    assert_no_laneless_rows(&gov, &targets, "after the correction cut");
    drop(gov);
    journal
        .fail_after_write
        .store(false, std::sync::atomic::Ordering::SeqCst);

    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&restarted, &journal, &sink).await;
    let _ = restarted.hydrate_budgets_async(&cm, now).await;
    assert_no_laneless_rows(&restarted, &targets, "after the custody restore");
}

#[tokio::test]
async fn a_store_poisoned_by_an_unnamed_lane_row_heals_on_load() {
    let store = crate::real_store::core().await;
    let cm = grouped_cost();
    let key = key("vk_laneless_poisoned", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let targets = targets(&cm, &key, now);
    for target in &targets {
        store
            .ledger()
            .put_usage(
                &target.bucket,
                target.window,
                &UsageLedger {
                    requests: 1,
                    billable_requests: 0,
                    lanes: vec![LaneTokens {
                        scale: 0,
                        lane: String::new(),
                        usage_units: BTreeMap::new(),
                    }],
                },
            )
            .await
            .unwrap();
    }
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.hydrate_budgets_async(&cm, now)
        .await
        .expect("a count-free unnamed-lane row owes nothing and loads");
    assert_no_laneless_rows(&gov, &targets, "after loading the poisoned Store");
    assert_priced_at_zero(&gov, &cm, &key, now, "after loading the poisoned Store");
    gov.try_admit(&cm, &key, "", now)
        .expect("the healed group admits");
}

/// UPG-H9 (`cooldown__trip_then_serve`): the trip (pool 503) and the in-cooldown breaker
/// refusal (pool 503, no pick) are two lane-less units in a row; the request after the
/// cooldown is served on a named lane. Neither refusal may make the bucket refuse the next
/// admission as exhausted, and only the served unit is billed.
#[tokio::test]
async fn laneless_trip_then_refusal_then_serve_keeps_bucket_admissible() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_laneless_trip_then_serve", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    // (a) the trip: admitted, refused by the pool before any member binds its lane.
    let trip = gov
        .try_admit(&cm, &key, "", now)
        .expect("nothing spent yet");
    let unit = laneless_unit(&cm, &key, now, 0x51);
    let targets = unit.targets.clone();
    assert_eq!(
        targets.len(),
        2,
        "the key bucket and the group's day bucket"
    );
    assert!(gov.finish_unit_checkpoint(unit));
    drop(trip);
    assert_no_laneless_rows(&gov, &targets, "after the trip");

    // (b) the in-cooldown request: admitted, then refused by the breaker-open pool.
    let refused = gov
        .try_admit(&cm, &key, "", now)
        .expect("the request inside the cooldown is not refused as exhausted");
    assert!(gov.finish_unit_checkpoint(laneless_unit(&cm, &key, now, 0x52)));
    drop(refused);
    assert_no_laneless_rows(&gov, &targets, "after the in-cooldown refusal");

    // (c) past the cooldown: admitted and served on the named lane.
    let served = gov
        .try_admit(&cm, &key, "", now)
        .expect("the request past the cooldown is not refused as exhausted");
    gov.record_usage(&cm, &key, "", MODEL, &toks(100, 50), now);
    drop(served);
    gov.flush_unit_checkpoints().await.unwrap();

    assert_no_laneless_rows(&gov, &targets, "after the served request");
    for target in &targets {
        let map = gov.budget.read(&target.bucket);
        let cell = map
            .get(target.bucket.as_str())
            .expect("the admissions opened the cell");
        assert_eq!(
            cell.requests, 3,
            "bucket `{}`: both refusals and the served request are counted",
            target.bucket
        );
    }
    let states = gov.budget_state(&cm, &key, now);
    assert_eq!(states.len(), 2, "the key and the group are priced");
    for state in states {
        assert_eq!(
            state.spend_micros_at_current_rate, 150,
            "bucket `{}` prices (no LaneUnpriced) at the served unit's spend only",
            state.bucket_id
        );
    }
}

/// WHO: the settlement flusher's pass over four terminal units, each with one metering
/// operation to settle.
/// DOES: (SHUTDOWN-HANG F3.3, 8.3) the pass keeps its recovery events phase by phase: every
/// Intent in one keep (T), every Applied in one (K1), every Settled in one (K2). No event is
/// kept outside its phase's batch, and every unit is settled and removed.
/// WHY: one keep per operation per state made a drain cost three store round trips per
/// operation, so settlement at shutdown was bounded by store latency (SHUTDOWN-HANG 1.7).
#[tokio::test]
async fn a_flush_pass_keeps_each_recovery_phase_in_one_batch() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_lockstep_phases", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;
    for id in 0x61..=0x64u8 {
        let grant = gov.try_admit(&cm, &key, "", now).expect("admitted");
        let mut unit = laneless_unit(&cm, &key, now, id);
        unit.metered = true;
        unit.provider = Some("lockstep".into());
        assert!(gov.finish_unit_checkpoint(unit));
        drop(grant);
    }
    gov.flush_unit_checkpoints().await.unwrap();
    assert!(
        sink.replay().await.unwrap().is_empty(),
        "every unit is settled and removed"
    );
    assert_eq!(
        journal.batches.lock().unwrap().clone(),
        vec![4, 4, 4],
        "T, K1 and K2: one keep of four events each"
    );
    assert_eq!(
        journal.persists.load(std::sync::atomic::Ordering::Relaxed),
        12,
        "no event is kept outside its phase's batch"
    );
}

/// Signs unit checkpoints and confirms every audit line (the line is not under test here).
struct Signer(busbar_kernel_audit::AuditSigningKey);
#[async_trait::async_trait]
impl crate::governance::unit_checkpoint_store::UnitCheckpointAudit for Signer {
    fn keys(&self) -> busbar_kernel_audit::AuditKeySet {
        let mut keys = busbar_kernel_audit::AuditKeySet::new();
        keys.insert(
            busbar_kernel_audit::AuditVerifyingKey::from_hex(&self.0.public_key_hex()).unwrap(),
        );
        keys
    }
    async fn sign_checkpoints(&self, bodies: &[&[u8]]) -> RecordStoreResult<Vec<Vec<u8>>> {
        Ok(bodies
            .iter()
            .map(|body| self.0.sign_checkpoint_body(body))
            .collect())
    }
    async fn confirm(
        &self,
        _: &UnitCheckpoint,
        _: Option<crate::persistence::journal::runtime::Carried>,
    ) -> RecordStoreResult<()> {
        Ok(())
    }
    async fn recover(&self, _: &UnitCheckpoint) -> RecordStoreResult<()> {
        Ok(())
    }
}

/// WHO: the settlement flusher draining one pass of finished units with no handoffs, over the
/// store-backed recovery and unit checkpoint sinks, with no concurrent appender.
/// DOES: (SHUTDOWN-HANG F3.3, 8.3) the whole pass holds the node journal's lane exactly nine
/// times, whatever the batch size: P 2 (append, select), T 2, K1 2, K2 2, R 1 (delete); V, A and
/// every custody confirmation are lane-free (no fallback).
/// WHY: per-item lane holds capped settlement at about one item per store round trip and queued
/// every request-path append behind the flusher.
#[tokio::test]
async fn a_flush_pass_holds_the_journal_lane_nine_times() {
    let store = crate::real_store::core().await;
    let cm = grouped_cost();
    let key = key("vk_lane_holds", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let journal = crate::persistence::journal::runtime::RuntimeJournal::open(
        store.core(),
        7,
        crate::persistence::journal::runtime::BufferBudget {
            records: 1024,
            bytes: 4 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(Arc::new(
        crate::governance::persistence::recovery::StoreRecovery::new(
            journal.clone(),
            crate::teller::Kernel::new().durability_token(),
        )
        .unwrap(),
    ))
    .await
    .unwrap();
    assert_eq!(journal.lane_fallbacks(), 0, "nothing has confirmed yet");
    let evidence = Arc::new(
        crate::governance::unit_checkpoint_store::UnitCheckpointEvidence::new(
            journal.clone(),
            crate::teller::Kernel::new().durability_token(),
        ),
    );
    gov.attach_unit_checkpoint_sink(Arc::new(
        crate::governance::unit_checkpoint_store::StoreUnitCheckpoints::new(
            evidence,
            Arc::new(Signer(busbar_kernel_audit::AuditSigningKey::from_seed(
                &[0x39; 32],
            ))),
        ),
    ))
    .await
    .unwrap();
    assert!(gov.unit_checkpoints_enabled());
    // The replay confirm at attach runs on a journal nobody has claimed yet: 6426a6a085 decides
    // it under the driver, on purpose, exactly once.
    let attached = journal.lane_fallbacks();
    assert_eq!(
        attached, 1,
        "one lane fallback at attach, for the unclaimed journal"
    );
    for id in 0x71..=0x74u8 {
        let grant = gov.try_admit(&cm, &key, "", now).expect("admitted");
        let mut unit = laneless_unit(&cm, &key, now, id);
        unit.metered = true;
        unit.provider = Some("lane-holds".into());
        unit.audit = Some(b"{}".to_vec().into());
        assert!(gov.finish_unit_checkpoint(unit));
        drop(grant);
    }
    let before = journal.lane_holds();
    gov.flush_unit_checkpoints().await.unwrap();
    assert_eq!(
        journal.lane_holds() - before,
        9,
        "one pass: P 2, T 2, K1 2, K2 2, R 1"
    );
    assert_eq!(
        journal.lane_fallbacks() - attached,
        0,
        "no confirmation in the pass took the lane"
    );
}

/// One process's store-backed custody: its recovery and unit checkpoint sinks over a node journal
/// opened (or reopened, after a restart) on the shared Store.
async fn attach_store_custody(gov: &GovState, store: &Arc<CoreStore>) {
    let journal = crate::persistence::journal::runtime::RuntimeJournal::open(
        store.core(),
        7,
        crate::persistence::journal::runtime::BufferBudget {
            records: 1024,
            bytes: 4 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    gov.attach_recovery_sink(Arc::new(
        crate::governance::persistence::recovery::StoreRecovery::new(
            journal.clone(),
            crate::teller::Kernel::new().durability_token(),
        )
        .unwrap(),
    ))
    .await
    .unwrap();
    let evidence = Arc::new(
        crate::governance::unit_checkpoint_store::UnitCheckpointEvidence::new(
            journal,
            crate::teller::Kernel::new().durability_token(),
        ),
    );
    gov.attach_unit_checkpoint_sink(Arc::new(
        crate::governance::unit_checkpoint_store::StoreUnitCheckpoints::new(
            evidence,
            Arc::new(Signer(busbar_kernel_audit::AuditSigningKey::from_seed(
                &[0x6a; 32],
            ))),
        ),
    ))
    .await
    .unwrap();
    assert!(gov.unit_checkpoints_enabled());
}

/// Every chain bucket's spend, in micros at the card's current rate, by bucket.
fn spend(gov: &GovState, cm: &CostBasis, key: &VirtualKey, now: u64) -> BTreeMap<String, i64> {
    gov.budget_state(cm, key, now)
        .into_iter()
        .map(|state| (state.bucket_id, state.spend_micros_at_current_rate))
        .collect()
}

/// The key's metering rows in the unit's metering bucket: (requests, input tokens, scale).
async fn metering(gov: &GovState, key: &VirtualKey, now: u64) -> Vec<(u64, i128, u32)> {
    gov.metering_for_async(crate::governance::metering_bucket(now))
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.key_id == key.id)
        .map(|row| {
            let input = row.usage_units.get("input").copied().unwrap_or(0);
            (row.requests, input, row.scale)
        })
        .collect()
}

/// PROOF-106 (LEDGER F-6), RESTART OVER A JOURNAL WITH AN OPEN UNIT CHARGES ONCE. Two GovStates
/// on one core and the same Store: the first persists a running unit with 100 input tokens and
/// dies before the unit ends. The second replays it from the node journal as recovered custody;
/// its settlement (usage recovery into the Store, then the hot targets re-read from the Store)
/// must charge exactly the 100 tokens once, in the budget book and in metering. Further flush
/// passes, a budget flush and hydrate, and a third restart over the same Store add nothing.
#[tokio::test]
async fn a_restart_over_a_journal_with_an_open_unit_charges_it_once() {
    const TOKENS: u64 = 100;
    let store = crate::real_store::core().await;
    let cm = grouped_cost();
    let key = key("vk_restart_open_unit", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let mut open = laneless_unit(&cm, &key, now, 0x6a);
    open.lane = MODEL.into();
    open.provider = Some("restart".into());
    open.metered = true;
    open.audit = Some(b"{}".to_vec().into());
    open.units = BTreeMap::from([(
        busbar_contract::test_units::UNIT_INPUT.into(),
        busbar_contract::Count::from(TOKENS),
    )]);
    let none: BTreeMap<String, i64> = targets(&cm, &key, now)
        .into_iter()
        .map(|target| (target.bucket, 0))
        .collect();
    // The card prices one input token at one micro.
    let charged = i64::try_from(TOKENS).unwrap();
    let once: BTreeMap<String, i64> = none
        .keys()
        .map(|bucket| (bucket.clone(), charged))
        .collect();
    assert_eq!(once.len(), 2, "the key bucket and the group's day bucket");

    // The first process: the running unit is durable in the journal, and charged nothing yet.
    let first = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach_store_custody(&first, &store).await;
    first.stage_unit_checkpoint(open.clone());
    first.flush_unit_checkpoints().await.unwrap();
    assert!(
        first.unit_checkpoint_pending(&open.id),
        "the running unit stays in custody"
    );
    first.flush_budgets().await;
    first.flush_metering().await;
    assert_eq!(
        spend(&first, &cm, &key, now),
        none,
        "an open unit is not charged"
    );
    assert!(metering(&first, &key, now).await.is_empty());
    drop(first);

    // The restart: the open unit is replayed, settled and removed, charged exactly once.
    let second = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    second.hydrate_budgets_async(&cm, now).await.unwrap();
    attach_store_custody(&second, &store).await;
    for pass in 0..3 {
        second.flush_unit_checkpoints().await.unwrap();
        assert!(
            !second.unit_checkpoint_pending(&open.id),
            "the replayed unit settled (pass {pass})"
        );
        assert_eq!(
            spend(&second, &cm, &key, now),
            once,
            "the replayed unit is charged exactly once (pass {pass})"
        );
    }
    second.flush_budgets().await;
    second.flush_metering().await;
    second.hydrate_budgets_async(&cm, now).await.unwrap();
    assert_eq!(
        spend(&second, &cm, &key, now),
        once,
        "a budget flush and hydrate add nothing"
    );
    let billed = metering(&second, &key, now).await;
    assert_eq!(billed.len(), 1, "one metering row: {billed:?}");
    let (requests, input, scale) = billed[0];
    assert_eq!(requests, 1, "one request billed");
    assert_eq!(
        input,
        i128::from(TOKENS) * 10i128.pow(scale),
        "the input tokens billed exactly once"
    );
    drop(second);

    // A third process over the same Store finds nothing left to replay and the same one charge.
    let third = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    third.hydrate_budgets_async(&cm, now).await.unwrap();
    attach_store_custody(&third, &store).await;
    third.flush_unit_checkpoints().await.unwrap();
    third.flush_metering().await;
    assert!(!third.unit_checkpoint_pending(&open.id));
    assert_eq!(
        spend(&third, &cm, &key, now),
        once,
        "a restart after settlement charges nothing again"
    );
    assert_eq!(metering(&third, &key, now).await, billed);
}

/// WHO: the settlement flusher over a unit that ended in this process.
/// DOES: (K4A, e8a314bf) the flusher seals the unit's terminal vector here, so each revision-0
/// Intent, which carries its first-send time, is kept as sent here and the pass drives it to
/// Settled: the unit is removed in one pass.
/// WHY: building the terminal vector with a bare `initial()` dropped the `sent_here` fact that
/// `stage` used to record, so every Intent landed unknown and no terminal unit ever settled.
#[tokio::test]
async fn a_live_terminal_intent_is_marked_sent_here_and_settles() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_k4a_live_terminal", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;
    let grant = gov.try_admit(&cm, &key, "", now).expect("admitted");
    let mut unit = laneless_unit(&cm, &key, now, 0x81);
    unit.metered = true;
    unit.provider = Some("k4a-live".into());
    assert!(gov.finish_unit_checkpoint(unit.clone()));
    drop(grant);

    let item = gov
        .unit_flush_item(unit.id)
        .unwrap()
        .expect("the ended unit is in custody");
    assert!(item.sealed_here, "this process sealed the terminal vector");
    let terminal = item
        .snapshot
        .terminal
        .clone()
        .expect("the terminal is sealed");
    assert!(
        !terminal.is_empty(),
        "the metered unit has a terminal operation"
    );
    for event in &terminal {
        assert_eq!(event.revision, 0);
        assert_eq!(
            event.state,
            crate::governance::recovery::RecoveryState::Intent
        );
        assert!(event.first_sent_at_ms.is_some(), "a first-send time");
    }
    let sent = vec![true; terminal.len()];
    for result in gov.keep_recovery_events(&terminal, &sent).await {
        result.unwrap();
    }
    for event in &terminal {
        assert!(
            gov.recovery_sent_here(event.operation_id),
            "a live terminal Intent is marked sent here"
        );
    }

    // A second live unit is left wholly to the flusher: its own phase T marks it.
    let grant = gov.try_admit(&cm, &key, "", now).expect("admitted");
    let mut other = laneless_unit(&cm, &key, now, 0x83);
    other.metered = true;
    other.provider = Some("k4a-live".into());
    assert!(gov.finish_unit_checkpoint(other.clone()));
    drop(grant);

    gov.flush_unit_checkpoints().await.unwrap();
    for id in [unit.id, other.id] {
        assert!(
            !gov.unit_checkpoint_pending(&id),
            "the live unit settled and left the book"
        );
    }
    assert!(sink.replay().await.unwrap().is_empty(), "and the Store");
}

/// WHO: a restarted process whose Store holds a unit already sealed (terminal vector persisted)
/// by a process that died before selecting it.
/// DOES: (K4A) the replayed terminal is not sealed here: its Intents are kept without the
/// `sent_here` mark, land unknown, and the unit stays in custody. A later pass, and a keep that
/// names the now-selected Intent as sent here, mark nothing either.
/// WHY: the dead process may have sent those operations; their landing is unknown here.
#[tokio::test]
async fn a_store_recovered_terminal_intent_is_never_marked_sent_here() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_k4a_recovered_terminal", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();

    // The first process seals the unit's terminal and persists it, then dies before phase T.
    let first = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&first, &journal, &sink).await;
    let grant = first.try_admit(&cm, &key, "", now).expect("admitted");
    let mut unit = laneless_unit(&cm, &key, now, 0x82);
    unit.metered = true;
    unit.provider = Some("k4a-recovered".into());
    assert!(first.finish_unit_checkpoint(unit.clone()));
    drop(grant);
    let item = first
        .unit_flush_item(unit.id)
        .unwrap()
        .expect("the ended unit is in custody");
    let terminal = item
        .snapshot
        .terminal
        .clone()
        .expect("the terminal is sealed");
    assert!(
        !terminal.is_empty(),
        "the metered unit has a terminal operation"
    );
    sink.persist(&item.snapshot).await.unwrap();
    drop(first);

    // The restart replays the sealed terminal from the Store.
    let second = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&second, &journal, &sink).await;
    let assert_unmarked = |when: &str| {
        for event in &terminal {
            assert!(
                !second.recovery_sent_here(event.operation_id),
                "{when}: a Store-recovered Intent is never marked sent here"
            );
            assert_eq!(
                second.recovery_initial_event(event.operation_id).as_ref(),
                Some(event),
                "{when}: the replayed Intent is the selected initial custody"
            );
            assert_ne!(
                second.recovery_event(event.operation_id).map(|e| e.state),
                Some(crate::governance::recovery::RecoveryState::Settled),
                "{when}: an Intent of unknown landing does not settle"
            );
        }
        assert!(
            second.unit_checkpoint_pending(&unit.id),
            "{when}: the unit stays in custody"
        );
    };
    assert_unmarked("after the boot flush");
    assert!(
        second.flush_unit_checkpoints().await.is_err(),
        "the unit still awaits resolution"
    );
    assert_unmarked("after another pass");
    let sent = vec![true; terminal.len()];
    let _ = second.keep_recovery_events(&terminal, &sent).await;
    assert_unmarked("after a sent-here keep of a selected Intent");
}

/// WHO: a restarted process whose Store holds a unit whose terminal was fully durable before the
/// crash: the first process sealed it (`sealed_here`), persisted the sealed snapshot (phase P)
/// and kept its Intents as sent here (phase T), then died before they settled.
/// DOES: (K4A ruling) after replay the unit's flush item is never `sealed_here`, before or after
/// another pass, and none of its replayed Intents is marked sent here: each keeps its unknown
/// landing and the unit stays in custody.
/// WHY: `sealed_here` is a fact about this process. A terminal durable before the crash was
/// sealed and possibly sent by the dead process; marking it here would resend or settle an
/// operation whose landing this process cannot know.
#[tokio::test]
async fn a_terminal_durable_before_the_crash_is_never_sealed_here_after_replay() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_k4a_durable_terminal", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();

    // The first process seals the terminal, persists it (P) and keeps its Intents (T), then dies.
    let first = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&first, &journal, &sink).await;
    let grant = first.try_admit(&cm, &key, "", now).expect("admitted");
    let mut unit = laneless_unit(&cm, &key, now, 0x84);
    unit.metered = true;
    unit.provider = Some("k4a-durable".into());
    assert!(first.finish_unit_checkpoint(unit.clone()));
    drop(grant);
    let item = first
        .unit_flush_item(unit.id)
        .unwrap()
        .expect("the ended unit is in custody");
    assert!(item.sealed_here, "the first process sealed the terminal");
    let terminal = item
        .snapshot
        .terminal
        .clone()
        .expect("the terminal is sealed");
    assert!(
        !terminal.is_empty(),
        "the metered unit has a terminal operation"
    );
    sink.persist(&item.snapshot).await.unwrap();
    let sent = vec![true; terminal.len()];
    for result in first.keep_recovery_events(&terminal, &sent).await {
        result.unwrap();
    }
    for event in &terminal {
        assert!(
            first.recovery_sent_here(event.operation_id),
            "the first process kept its Intent as sent here"
        );
    }
    drop(first);

    // The restart replays both the sealed snapshot and the kept Intents.
    let second = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&second, &journal, &sink).await;
    let assert_not_sealed_here = |when: &str| {
        let item = second
            .unit_flush_item(unit.id)
            .unwrap()
            .expect("the replayed unit is in custody");
        assert!(
            !item.sealed_here,
            "{when}: a terminal durable before the crash is never sealed here"
        );
        assert_eq!(
            item.snapshot.terminal.as_ref(),
            Some(&terminal),
            "{when}: the replayed terminal is the durable one, not a reseal"
        );
        for event in &terminal {
            assert!(
                !second.recovery_sent_here(event.operation_id),
                "{when}: a replayed durable Intent is never marked sent here"
            );
            assert_ne!(
                second.recovery_event(event.operation_id).map(|e| e.state),
                Some(crate::governance::recovery::RecoveryState::Settled),
                "{when}: an Intent of unknown landing does not settle"
            );
        }
        assert!(
            second.unit_checkpoint_pending(&unit.id),
            "{when}: the unit stays in custody"
        );
    };
    assert_not_sealed_here("after the boot flush");
    assert!(
        second.flush_unit_checkpoints().await.is_err(),
        "the unit still awaits resolution"
    );
    assert_not_sealed_here("after another pass");
}

// R0 (SETTLE-THROUGHPUT, designer ruling 2026-11-24): phase T restores a terminal operation's
// receipt from ONE selection replay per flush batch, taken under the flushing lock before the
// batch's first keep, instead of one full replay per operation. The tests below count
// `replay_selections` on the test recovery sink and model the keep's head predicate there.

/// Finish one metered, lane-less unit per id: one terminal metering operation each.
fn r0_finish(
    gov: &GovState,
    cm: &CostBasis,
    key: &VirtualKey,
    now: u64,
    ids: std::ops::RangeInclusive<u8>,
    provider: &str,
) {
    for id in ids {
        let grant = gov.try_admit(cm, key, "", now).expect("admitted");
        let mut unit = laneless_unit(cm, key, now, id);
        unit.metered = true;
        unit.provider = Some(provider.into());
        assert!(gov.finish_unit_checkpoint(unit));
        drop(grant);
    }
}

fn r0_replays(journal: &Journal) -> usize {
    journal.replays.load(std::sync::atomic::Ordering::SeqCst)
}

/// The operations this sink was asked to keep, in order, with every revision asked for.
fn r0_asked(journal: &Journal) -> Vec<([u8; 16], u64)> {
    journal.persisted_ops.lock().unwrap().clone()
}

/// The operations whose Intent (revision 0) this sink was asked to keep, in first-asked order.
fn r0_operations(journal: &Journal) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    for (operation, revision) in r0_asked(journal) {
        if revision == 0 && !out.contains(&operation) {
            out.push(operation);
        }
    }
    out
}

/// Each operation's selected revisions in this sink (the recovery book's durable side).
fn r0_selected_revisions(journal: &Journal, operation: [u8; 16]) -> Vec<u64> {
    let mut revisions: Vec<u64> = journal
        .selected
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.operation_id == operation)
        .map(|event| event.revision)
        .collect();
    revisions.sort_unstable();
    revisions
}

/// WHO: one flush batch of fresh terminal operations, over a recovery sink that already holds
/// H settled chains.
/// DOES: (R0 test 1) phase T reads the sink's selections exactly once per batch, whatever the
/// number of fresh operations B and of existing heads H: 4 fresh over 0 heads, then 8 fresh over
/// 4 heads, each one replay. Every unit still settles and is removed.
/// WHY: one full replay per operation (every head walked and verified, three head scans) made a
/// batch cost B x O(H) store round trips; settlement fell behind arrival and the custody cap
/// tripped (SETTLE-THROUGHPUT).
#[tokio::test]
async fn r0_a_flush_batch_replays_the_recovery_selections_once_whatever_the_heads() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_r0_once", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    let before = r0_replays(&journal);
    r0_finish(&gov, &cm, &key, now, 0x81..=0x84, "r0-once");
    gov.flush_unit_checkpoints().await.unwrap();
    assert!(
        sink.replay().await.unwrap().is_empty(),
        "every unit is settled and removed"
    );
    assert_eq!(
        r0_replays(&journal) - before,
        1,
        "B = 4 fresh operations over H = 0 heads: one selection replay for the batch"
    );

    // The first batch's settled chains stay in this sink: H = 4.
    let before = r0_replays(&journal);
    r0_finish(&gov, &cm, &key, now, 0x85..=0x8c, "r0-once");
    gov.flush_unit_checkpoints().await.unwrap();
    assert!(
        sink.replay().await.unwrap().is_empty(),
        "every unit is settled and removed"
    );
    assert_eq!(
        r0_replays(&journal) - before,
        1,
        "B = 8 fresh operations over H = 4 heads: still one selection replay (cost per operation \
         does not grow with H)"
    );
}

/// WHO: a batch whose snapshot said "no selection" for an operation, and a second writer that
/// selects a rival Intent of that operation after the snapshot and before the keep.
/// DOES: (R0 test 2) the keep carries the head-Absent predicate and ends in ConditionConflict;
/// the operation is never applied (no Applied or Settled is ever asked for), its unit stays in
/// custody, and the operation then takes its own full per-operation read (a second replay).
/// WHY: a stale batch snapshot must fail closed: the keep's predicate, not the snapshot, decides.
#[tokio::test]
async fn r0_a_head_moved_after_the_snapshot_conflicts_and_rereads_never_applies() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_r0_rival", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;
    journal
        .head_predicates
        .store(true, std::sync::atomic::Ordering::SeqCst);

    r0_finish(&gov, &cm, &key, now, 0x91..=0x91, "r0-rival");
    journal
        .rival_before_keep
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let before = r0_replays(&journal);
    assert!(
        gov.flush_unit_checkpoints().await.is_err(),
        "the unit does not settle"
    );
    let operations = r0_operations(&journal);
    assert_eq!(operations.len(), 1, "one terminal operation");
    let operation = operations[0];
    assert!(
        r0_asked(&journal)
            .iter()
            .all(|(asked, revision)| *asked != operation || *revision == 0),
        "the conflicted operation is never applied: no Applied or Settled is asked for"
    );
    assert_eq!(
        sink.replay().await.unwrap().len(),
        1,
        "the unit stays in custody"
    );
    assert_eq!(
        r0_replays(&journal) - before,
        2,
        "the batch snapshot, then the conflicted operation's own full read"
    );
}

/// WHO: the budget flusher's tick pass and a drain pass started together over the same book.
/// DOES: (R0 test 3) both passes return Ok, every unit is settled and removed, and each
/// operation's Intent, Applied and Settled are each asked for exactly once: billed once.
/// WHY: the batch snapshot lives inside one pass under the flushing lock; it is never shared
/// across passes or flushers, so a second pass cannot drive an operation from the first one's
/// snapshot.
#[tokio::test]
async fn r0_tick_and_drain_passes_in_parallel_bill_each_operation_once() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_r0_parallel", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    r0_finish(&gov, &cm, &key, now, 0xa1..=0xa4, "r0-parallel");
    let halt = || false;
    let (tick, drain) = tokio::join!(
        gov.flush_unit_checkpoints(),
        gov.flush_unit_checkpoints_until(&halt)
    );
    tick.unwrap();
    drain.unwrap();
    assert!(
        sink.replay().await.unwrap().is_empty(),
        "every unit is settled and removed"
    );
    let operations = r0_operations(&journal);
    assert_eq!(operations.len(), 4, "one terminal operation per unit");
    let asked = r0_asked(&journal);
    for operation in operations {
        for revision in 0..=2u64 {
            assert_eq!(
                asked
                    .iter()
                    .filter(|(o, r)| *o == operation && *r == revision)
                    .count(),
                1,
                "revision {revision} of each operation is kept exactly once"
            );
        }
    }
}

/// WHO: a batch of two units where, between the snapshot and the keep, the first unit's
/// operation turns out to be owned by another node.
/// DOES: (R0 test 4) that operation is held exactly as today: its keep is refused, it is never
/// applied, and its unit stays in custody over a second pass; the sibling unit settles in the
/// same batch, applied once.
/// WHY: the batch snapshot must not move a foreign (adoptable) operation onto this writer's
/// send path; adoption stays the operator's and the replay's business.
#[tokio::test]
async fn r0_a_foreign_operation_inside_the_batch_is_held_as_today() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_r0_foreign", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    r0_finish(&gov, &cm, &key, now, 0xb1..=0xb2, "r0-foreign");
    journal
        .foreign_before_keep
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        gov.flush_unit_checkpoints().await.is_err(),
        "the foreign operation's unit does not settle"
    );
    let operations = r0_operations(&journal);
    assert_eq!(operations.len(), 2, "one terminal operation per unit");
    let (foreign, sibling) = (operations[0], operations[1]);
    assert_eq!(
        sink.replay().await.unwrap().len(),
        1,
        "the foreign operation's unit is held; its sibling settled"
    );
    assert_eq!(
        r0_selected_revisions(&journal, sibling),
        vec![0, 1, 2],
        "the sibling is kept Intent, Applied, Settled"
    );
    assert!(
        gov.flush_unit_checkpoints().await.is_err(),
        "a second pass still holds it"
    );
    assert!(
        r0_asked(&journal)
            .iter()
            .all(|(asked, revision)| *asked != foreign || *revision == 0),
        "the foreign operation is never applied by this writer"
    );
    assert_eq!(sink.replay().await.unwrap().len(), 1, "still in custody");
}

/// WHO: a pass whose store is lost after the batch snapshot and before keep K (K = T, K1, K2).
/// DOES: (R0 test 5) the failed keep writes nothing; later passes in the same process (each
/// with its own fresh snapshot) settle every unit, and the durable books equal the no-crash
/// run: each operation selected Intent, Applied and Settled once, every unit removed.
/// WHY: a loss between the snapshot and the apply loses only RAM; the next pass re-reads.
#[tokio::test]
async fn r0_a_loss_after_the_snapshot_before_each_keep_settles_as_the_no_crash_run() {
    for keep in 0..3usize {
        let store = crate::real_store::core().await;
        let journal = Arc::new(Journal::default());
        let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
        let cm = grouped_cost();
        let key = key(&format!("vk_r0_loss_{keep}"), Some("g"));
        store.identity().put_key(&key).await.unwrap();
        let now = crate::store::now();
        let gov = GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap();
        attach(&gov, &journal, &sink).await;

        r0_finish(&gov, &cm, &key, now, 0xc1..=0xc2, "r0-loss");
        let first = journal.batches.lock().unwrap().len();
        *journal.fail_batch_at.lock().unwrap() = Some(first + keep);
        let _ = gov.flush_unit_checkpoints().await;
        for _ in 0..4 {
            if sink.replay().await.unwrap().is_empty() {
                break;
            }
            let _ = gov.flush_unit_checkpoints().await;
        }
        assert!(
            sink.replay().await.unwrap().is_empty(),
            "lost before keep {keep}: every unit settles and is removed"
        );
        let operations = r0_operations(&journal);
        assert_eq!(
            operations.len(),
            2,
            "lost before keep {keep}: two operations"
        );
        for operation in operations {
            assert_eq!(
                r0_selected_revisions(&journal, operation),
                vec![0, 1, 2],
                "lost before keep {keep}: the books equal the no-crash run"
            );
        }
    }
}

/// WHO: a process restarted over units whose Intents were never kept (the T keep was lost),
/// so every unit comes back as a recovered snapshot.
/// DOES: (R0 condition 5) the restart path is unchanged: each recovered operation takes the
/// full per-operation receipt restore (one replay each), never the batch snapshot. The count is
/// the attach's own replay plus one per recovered operation.
/// WHY: a recovered snapshot's operations may already have a selection or receipt from before
/// the crash; R0 narrows only the live, sealed-here path.
#[tokio::test]
async fn r0_a_recovered_snapshot_takes_the_full_per_operation_restore() {
    let store = crate::real_store::core().await;
    let journal = Arc::new(Journal::default());
    let sink = crate::governance::unit_checkpoint_store::fixture::sink().await;
    let cm = grouped_cost();
    let key = key("vk_r0_restart", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach(&gov, &journal, &sink).await;

    r0_finish(&gov, &cm, &key, now, 0xd1..=0xd2, "r0-restart");
    let first = journal.batches.lock().unwrap().len();
    *journal.fail_batch_at.lock().unwrap() = Some(first);
    let _ = gov.flush_unit_checkpoints().await;
    assert_eq!(
        sink.replay().await.unwrap().len(),
        2,
        "both units are durable with their sealed terminal"
    );
    drop(gov);
    *journal.fail_batch_at.lock().unwrap() = None;

    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let before = r0_replays(&journal);
    restarted
        .attach_recovery_sink(journal.clone())
        .await
        .unwrap();
    let _ = restarted.attach_unit_checkpoint_sink(sink.clone()).await;
    assert_eq!(
        r0_replays(&journal) - before,
        1 + 2,
        "the attach's replay, then one full restore per recovered operation"
    );
}

// R0b (SETTLE-THROUGHPUT, loop 40085 DIAG-SETTLE): R0's one replay per batch still scanned every
// recovery head in the Store, so one batch cost grew with the backlog (19,830 heads: 43,522 round
// trips, 17 s in `phase.T.replay`). The receipt restore needs the stored selection only of the
// batch's own operations.

/// Counts every store round trip (read, scan, commit, clock) made through it.
struct CountingRoundTrips {
    actual: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    calls: std::sync::atomic::AtomicU64,
}
impl CountingRoundTrips {
    fn now(&self) -> u64 {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn tally(&self) {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}
impl busbar_contract::persistence::PersistenceBackend for CountingRoundTrips {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.tally();
        self.actual.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.tally();
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.tally();
        self.actual.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.tally();
        self.actual.clock(dataset)
    }
}

/// A fresh root usage Intent (revision 0, first sent now) for a raw recovery operation of its own.
fn r0b_usage_intent(bucket: &str) -> crate::governance::recovery::RecoveryEvent {
    let sent = crate::store::now_ms();
    let child = GovState::usage_recovery_child(
        bucket,
        0,
        crate::governance::exact_debt::ExactUsageDelta {
            requests: 1,
            billable_requests: 1,
            ..Default::default()
        },
        Default::default(),
        sent,
    )
    .unwrap()
    .expect("a non-zero usage child");
    crate::governance::recovery::RecoveryEvent {
        operation_id: child.operation_id,
        revision: 0,
        previous_event: None,
        kind: child.kind,
        body_fingerprint: child.body_fingerprint,
        state: crate::governance::recovery::RecoveryState::Intent,
        first_sent_at_ms: child.first_sent_at_ms,
        payload: child.payload,
    }
}

/// Keep `count` own-node recovery heads that stay selected and unsettled: the backlog.
async fn r0b_backlog(gov: &GovState, count: usize) {
    let heads: Vec<_> = (0..count)
        .map(|_| r0b_usage_intent("r0b-backlog"))
        .collect();
    for chunk in heads.chunks(64) {
        for result in gov
            .keep_recovery_events(chunk, &vec![false; chunk.len()])
            .await
        {
            result.unwrap();
        }
    }
}

/// The store round trips one flush pass spends settling one batch of four live units, over a
/// store-backed recovery that already holds `backlog` own-node heads.
async fn r0b_pass_round_trips(backlog: usize) -> u64 {
    let backend = Arc::new(CountingRoundTrips {
        actual: crate::real_store::native_backend().await,
        calls: std::sync::atomic::AtomicU64::new(0),
    });
    let store = crate::real_store::core_over(backend.clone()).await;
    let cm = grouped_cost();
    let key = key(&format!("vk_r0b_backlog_{backlog}"), Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    attach_store_custody(&gov, &store).await;
    r0b_backlog(&gov, backlog).await;

    r0_finish(&gov, &cm, &key, now, 0xe1..=0xe4, "r0b-backlog");
    let before = backend.now();
    gov.flush_unit_checkpoints().await.unwrap();
    let spent = backend.now() - before;
    for id in 0xe1..=0xe4u8 {
        assert!(
            !gov.unit_checkpoint_pending(&[id; 16]),
            "backlog {backlog}: the live unit settled and left the book"
        );
    }
    spent
}

/// WHO: the settlement flusher's phase T over one batch of four live units it sealed, beside a
/// backlog of N own-node recovery heads (selected, unsettled, still in the Store).
/// DOES: (R0b) the round trips the pass spends do not grow with N: the receipt restore reads only
/// the batch's own operations' heads (keyed), never every head in the Store. N = 0 against
/// N = 400: at most a small constant apart, whatever N.
/// WHY: R0's one replay per batch scanned and verified every head (19,830 heads: 43,522 round
/// trips and 17 s for one batch of 128), so settlement slowed as it fell behind and could never
/// catch up before the 20,000 custody cap refused new work (SETTLE-THROUGHPUT, loop 40085).
#[tokio::test]
async fn r0b_a_batch_restore_costs_the_same_whatever_the_backlog() {
    let without = r0b_pass_round_trips(0).await;
    let with = r0b_pass_round_trips(400).await;
    assert!(
        with <= without + 32,
        "one batch of 4 live units: {without} store round trips over no backlog, {with} over \
         400 backlog heads; the receipt restore must read only the batch's own heads"
    );
}

/// `attach_store_custody`, handing back the store-backed recovery sink it attached.
async fn r0b_attach(
    gov: &GovState,
    store: &Arc<CoreStore>,
) -> Arc<crate::governance::persistence::recovery::StoreRecovery> {
    let journal = crate::persistence::journal::runtime::RuntimeJournal::open(
        store.core(),
        7,
        crate::persistence::journal::runtime::BufferBudget {
            records: 1024,
            bytes: 4 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let recovery = Arc::new(
        crate::governance::persistence::recovery::StoreRecovery::new(
            journal.clone(),
            crate::teller::Kernel::new().durability_token(),
        )
        .unwrap(),
    );
    gov.attach_recovery_sink(recovery.clone()).await.unwrap();
    let evidence = Arc::new(
        crate::governance::unit_checkpoint_store::UnitCheckpointEvidence::new(
            journal,
            crate::teller::Kernel::new().durability_token(),
        ),
    );
    gov.attach_unit_checkpoint_sink(Arc::new(
        crate::governance::unit_checkpoint_store::StoreUnitCheckpoints::new(
            evidence,
            Arc::new(Signer(busbar_kernel_audit::AuditSigningKey::from_seed(
                &[0x6b; 32],
            ))),
        ),
    ))
    .await
    .unwrap();
    assert!(gov.unit_checkpoints_enabled());
    recovery
}

/// WHO: the store-backed recovery sink answering the flush batch's keyed receipt read, beside its
/// full selection replay, over one Store.
/// DOES: (R0b) for a mixed batch the keyed read answers each operation exactly as the full replay
/// does: a fresh operation (no head) and a removed one (its head deleted with its settled unit)
/// have no selection; an operation with a stored Intent, and one whose head moved on to Applied,
/// have the replay's own selection, endpoint for endpoint. An operation whose head another node
/// owns is answered `Replay`, and through the governor both restores refuse it alike, leaving it
/// out of custody.
/// WHY: the batch snapshot must give each operation the selection, or the refusal, the full
/// replay gives it; only its cost changes (O(batch), not O(heads in the Store)).
#[tokio::test]
async fn r0b_the_keyed_batch_read_answers_each_operation_as_the_full_replay() {
    use crate::governance::recovery::{RecoverySink as _, RecoveryState, UnitReceiptSnapshot};
    use crate::off_path::governance::recovery::KeyedSelection;
    let backend = Arc::new(crate::real_store::memory_backend::MemoryBackend::default());
    let store = crate::real_store::core_over(backend.clone()).await;
    let cm = grouped_cost();
    let key = key("vk_r0b_equivalence", Some("g"));
    store.identity().put_key(&key).await.unwrap();
    let now = crate::store::now();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let recovery = r0b_attach(&gov, &store).await;

    // Removed: a live unit settled and removed, its heads deleted with it.
    r0_finish(&gov, &cm, &key, now, 0xf1..=0xf1, "r0b-equivalence");
    let removed: Vec<[u8; 16]> = gov
        .unit_flush_item([0xf1; 16])
        .unwrap()
        .expect("the ended unit is in custody")
        .snapshot
        .terminal
        .iter()
        .flatten()
        .map(|initial| initial.operation_id)
        .collect();
    assert!(
        !removed.is_empty(),
        "the metered unit has a terminal operation"
    );
    gov.flush_unit_checkpoints().await.unwrap();
    assert!(
        !gov.unit_checkpoint_pending(&[0xf1; 16]),
        "settled and removed"
    );

    // Stored: an Intent selected in the Store. Moved: an Intent whose head moved on to Applied.
    let stored = r0b_usage_intent("r0b-equivalence");
    let moved = r0b_usage_intent("r0b-equivalence");
    let applied = moved
        .checkpoint(RecoveryState::Applied, moved.payload.clone())
        .unwrap();
    for event in [&stored, &moved, &applied] {
        for result in gov
            .keep_recovery_events(std::slice::from_ref(event), &[false])
            .await
        {
            result.unwrap();
        }
    }
    // Fresh: never kept.
    let fresh = r0b_usage_intent("r0b-equivalence");

    let full: std::collections::HashMap<[u8; 16], _> = recovery
        .replay_selections()
        .await
        .unwrap()
        .into_iter()
        .map(|selection| (selection.initial.operation_id, selection))
        .collect();
    let mut batch = vec![fresh.operation_id, stored.operation_id, moved.operation_id];
    batch.extend(removed.iter().copied());
    let keyed = recovery.replay_selections_of(&batch).await.unwrap();
    assert_eq!(keyed.len(), batch.len(), "one answer per operation");
    for (operation, answer) in batch.iter().zip(&keyed) {
        let expected = full
            .get(operation)
            .cloned()
            .map_or(KeyedSelection::NoSelection, KeyedSelection::Selected);
        assert_eq!(
            *answer,
            expected,
            "operation {}: the keyed read answers as the full replay",
            hex::encode(operation)
        );
    }
    assert_eq!(keyed[0], KeyedSelection::NoSelection, "fresh: no head");
    let KeyedSelection::Selected(selection) = &keyed[1] else {
        panic!("stored: {:?}", keyed[1]);
    };
    assert_eq!(
        (&selection.initial, &selection.selected),
        (&stored, &stored)
    );
    let KeyedSelection::Selected(selection) = &keyed[2] else {
        panic!("moved: {:?}", keyed[2]);
    };
    assert_eq!(
        (&selection.initial, &selection.selected),
        (&moved, &applied),
        "moved: the replay's current endpoint"
    );
    for answer in &keyed[3..] {
        assert_eq!(
            *answer,
            KeyedSelection::NoSelection,
            "removed: an absent head still reads as absent"
        );
    }

    // Foreign: a head another node (9) owns. The keyed read leaves it to the full replay, and the
    // governor's restore through the batch snapshot refuses it exactly as the full restore does.
    let foreign = r0b_usage_intent("r0b-equivalence");
    let head = format!(
        "{{\"version\":1,\"node\":9,\"sequence\":1,\"revision\":0,\"event_digest\":{:?}}}",
        foreign.fingerprint().unwrap()
    )
    .into_bytes();
    let at =
        crate::governance::persistence::recovery::legacy_head_address(&foreign.operation_id, &head)
            .unwrap();
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .insert(at, busbar_contract::Secret::new(head));
    assert_eq!(
        recovery
            .replay_selections_of(&[foreign.operation_id])
            .await
            .unwrap(),
        vec![KeyedSelection::Replay],
        "foreign: only the full replay (with its adoption) can answer"
    );
    let full = gov.restore_unit_terminal_receipt(&foreign).await;
    let mut receipts = UnitReceiptSnapshot::of_batch([foreign.clone()]);
    let snapshot = gov
        .restore_unit_terminal_receipt_from(&foreign, &mut receipts)
        .await;
    assert_eq!(
        (full.is_err(), snapshot.is_err()),
        (true, true),
        "foreign: both restores refuse alike ({full:?}, {snapshot:?})"
    );
    assert!(
        gov.recovery_event(foreign.operation_id).is_none(),
        "foreign: never taken into this node's custody"
    );
}
