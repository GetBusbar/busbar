// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json;

const MODEL: &str = "ordinary-unknown-model";
const FIRST_INPUT: u64 = 7;
const LATER_INPUT: u64 = 11;

fn accrue_plain(gov: &GovState, bucket: &str, count: u64) {
    let mut cells = gov.budget.write(bucket);
    let cell = cells
        .entry(bucket.into())
        .or_insert_with(|| BudgetCell::fresh(0));
    cell.accrue(MODEL, 0, &tt(count));
    cell.dirty = true;
    cell.last_touch = crate::store::now();
}

/// A raw usage Intent for `count` input widgets of MODEL on `bucket` (window 0), captured and
/// sent by `gov` through the raw usage capture: the custody a negative capture keeps, and the one
/// an older 1.6.0 process kept for every ordinary flush. The capture reads a scratch cell, never
/// the budget table, so the tick writes nothing for it. A lost reply leaves the Intent selected
/// (the drive's error is the lost reply, read by the caller's own assertions).
async fn kept_raw_intent(gov: &GovState, bucket: &str, count: u64) {
    let mut scratch = BudgetCell::fresh(0);
    scratch.accrue(MODEL, 0, &tt(count));
    let flight = gov
        .capture_usage_recovery(
            bucket,
            0,
            crate::governance::exact_debt::ExactUsageDelta::of(&scratch, false),
            crate::governance::exact_debt::ExactUsageDelta::of(&scratch, true),
            &gov.capture_foreign_settled_snapshot().await,
            crate::store::now_ms(),
        )
        .unwrap();
    assert!(flight.child.is_some(), "a positive raw usage child");
    let _lost_reply = gov.drive_durable_usage_flight(&flight).await;
}

/// The input widgets of MODEL the ledger holds for `bucket` in window 0.
async fn ledger_input(
    ledger: crate::governance::persistence::ledger::Ledger<'_>,
    bucket: &str,
) -> Option<u64> {
    ledger
        .get_usage(bucket, 0)
        .await
        .unwrap()
        .tokens_for_whole_test(MODEL)
}

/// Counts every store round trip (read, scan, commit, clock) made through it.
struct CountingRoundTrips {
    actual: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    calls: std::sync::atomic::AtomicU64,
}
impl CountingRoundTrips {
    fn now(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
    fn tally(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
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

/// WHO: the budget flusher's tick over one dirty ordinary cell (positive debt only), with the
/// production store-backed recovery sink attached (StoreRecovery over the node journal).
/// DOES: (G11, XRAY-ROUND2 section 3 and item 3 of section 10) the cell costs ONE deduped ledger
/// write: its prefetch read and its commit (2 store round trips; the bound leaves one for a clock
/// reading). The usage lands once, and no recovery operation is kept for it.
/// WHY: the budget flight as its own recovery operation (Intent, apply, Applied, Settled, each kept
/// and re-verified) cost 86 of the 269 store round trips per buffered request in CI; 1.5.5 wrote
/// one add_usage per dirty cell per tick. The ledger receipt of the write's operation id already
/// makes a resend exactly-once.
#[tokio::test]
async fn an_ordinary_dirty_cell_costs_one_deduped_ledger_write_per_tick() {
    let backend = Arc::new(CountingRoundTrips {
        actual: crate::real_store::native_backend().await,
        calls: std::sync::atomic::AtomicU64::new(0),
    });
    let store = crate::real_store::core_over(backend.clone()).await;
    let key = sample_key("vk_g11_one_write", "g11-one-write-generation");
    store.identity().put_key(&key).await.unwrap();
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
    assert!(gov.recovery_enabled());
    gov.flush_budgets().await;
    let idle_from = backend.now();
    assert_eq!(gov.flush_budgets().await, 0, "an idle tick writes nothing");
    let idle = backend.now() - idle_from;

    accrue_plain(&gov, &key.id, FIRST_INPUT);
    let from = backend.now();
    assert_eq!(gov.flush_budgets().await, 1, "the dirty cell is written");
    let cell = (backend.now() - from).saturating_sub(idle);
    assert_eq!(
        ledger_input(store.ledger(), &key.id).await,
        Some(FIRST_INPUT),
        "the tick write charges the cell once"
    );
    assert!(
        gov.recovery().list(None, 10).await.unwrap().is_empty(),
        "an ordinary positive cell keeps no recovery operation"
    );
    assert!(
        cell <= 3,
        "one dirty ordinary cell cost {cell} store round trips beyond an idle tick ({idle}); \
         one deduped ledger write is 2 (prefetch + commit)"
    );
}

/// WHO: the same tick write with recovery attached, when the store commits it but the reply is
/// lost (FlakyStore lose_usage_reply).
/// DOES: the chunk keeps its operation id and its debt; the next tick resends the same operation
/// and the ledger receipt answers it as already applied: charged once, never twice. No recovery
/// operation is made for it.
/// WHY: G11 removes the per-request recovery flight; exactly-once on a lost ack is the ledger
/// receipt of the retained operation id, not a kept Intent.
#[tokio::test]
async fn a_lost_ack_on_the_tick_write_charges_once_without_a_recovery_operation() {
    let store = Arc::new(FlakyStore::new().await);
    store.lose_usage_reply.store(true, Ordering::SeqCst);
    let key = sample_key("vk_g11_lost_ack", "g11-lost-ack-generation");
    store.identity().put_key(&key).await.unwrap();
    let journal = Arc::new(RecoveryJournal::default());
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    accrue_plain(&gov, &key.id, FIRST_INPUT);
    assert_eq!(
        gov.flush_budgets().await,
        0,
        "the lost reply keeps the chunk"
    );
    assert_eq!(
        ledger_input(store.ledger(), &key.id).await,
        Some(FIRST_INPUT),
        "the store committed the write whose reply was lost"
    );
    assert_eq!(gov.flush_budgets().await, 1, "the resend settles the chunk");
    assert_eq!(
        ledger_input(store.ledger(), &key.id).await,
        Some(FIRST_INPUT),
        "the resend replays its receipt; the cell is charged once"
    );
    assert!(
        journal.0.lock().unwrap().is_empty(),
        "an ordinary positive tick write keeps no recovery operation"
    );
}

/// WHO: the same tick write with recovery attached, when the store refuses it before any effect
/// (FlakyStore down).
/// DOES: the debt stays with its chunk (no under-charge); once the store is back the next tick
/// writes it once. No recovery operation is made for it.
#[tokio::test]
async fn a_refused_tick_write_is_retried_and_charged_once_without_a_recovery_operation() {
    let store = Arc::new(FlakyStore::new().await);
    let key = sample_key("vk_g11_refused", "g11-refused-generation");
    store.identity().put_key(&key).await.unwrap();
    let journal = Arc::new(RecoveryJournal::default());
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    accrue_plain(&gov, &key.id, FIRST_INPUT);
    store.set_down(true);
    assert_eq!(
        gov.flush_budgets().await,
        0,
        "the refused write keeps the chunk"
    );
    store.set_down(false);
    assert_eq!(ledger_input(store.ledger(), &key.id).await, None);
    assert_eq!(gov.flush_budgets().await, 1, "the retry writes the chunk");
    assert_eq!(
        ledger_input(store.ledger(), &key.id).await,
        Some(FIRST_INPUT),
        "the retry charges the cell once"
    );
    assert!(
        journal.0.lock().unwrap().is_empty(),
        "an ordinary positive tick write keeps no recovery operation"
    );
}

async fn ordinary_unknown_result_retries_once(unwind: bool) {
    let store = Arc::new(FlakyStore::new().await);
    store.lose_usage_reply.store(true, Ordering::SeqCst);
    store.unwind_usage.store(unwind, Ordering::SeqCst);
    let key = sample_key("vk_ordinary_unknown_commit", "ordinary-unknown-generation");
    store.identity().put_key(&key).await.unwrap();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    accrue_plain(&gov, &key.id, FIRST_INPUT);
    use futures::FutureExt;
    let first = std::panic::AssertUnwindSafe(gov.flush_budgets())
        .catch_unwind()
        .await;
    assert_eq!(first.is_err(), unwind);
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT)
    );
    accrue_plain(&gov, &key.id, LATER_INPUT);
    gov.flush_budgets().await;
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT + LATER_INPUT),
        "a committed ordinary flush must not be applied again when its reply was unknown"
    );
}

#[tokio::test]
async fn ordinary_small_usage_unknown_reply_does_not_duplicate_committed_effect() {
    Box::pin(ordinary_unknown_result_retries_once(false)).await;
}

#[tokio::test]
async fn ordinary_small_usage_unwind_does_not_duplicate_committed_effect() {
    Box::pin(ordinary_unknown_result_retries_once(true)).await;
}

/// Exact debt (item 19): a chunk whose reply was lost is resent with its operation however long
/// ago it was first sent (the chunk keeps no clock to compare), and the store replays Applied: no
/// retention give-up.
#[tokio::test]
async fn a_day_old_exact_debt_chunk_resends_its_operation_and_settles_once() {
    let store = Arc::new(FlakyStore::new().await);
    store.lose_usage_reply.store(true, Ordering::SeqCst);
    let key = sample_key("vk_day_old_chunk", "day-old-chunk-generation");
    store.identity().put_key(&key).await.unwrap();
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    accrue_plain(&gov, &key.id, FIRST_INPUT);
    assert_eq!(
        gov.flush_budgets().await,
        0,
        "the lost reply keeps the chunk"
    );
    assert_eq!(gov.flush_budgets().await, 1, "the resend settles the chunk");
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT),
        "the resend replays; the chunk applies once"
    );
}

/// Recovery (item 19): a raw intent sent from this process a day and a second ago is resent, not
/// turned LandedUnknown; only an unknown sent clock (after a restart) is.
/// Fixture (G11): an ordinary positive tick write is no longer a recovery operation, so the raw
/// Intent is kept by the raw usage capture itself (`kept_raw_intent`), as a negative capture and an
/// older 1.6.0 process's ordinary flush keep it. The expectations are unchanged.
#[tokio::test]
async fn a_day_old_raw_intent_sent_here_resends_instead_of_landing_unknown() {
    use super::super::recovery::RecoveryState;
    let store = Arc::new(FlakyStore::new().await);
    store.lose_usage_reply.store(true, Ordering::SeqCst);
    let key = sample_key("vk_day_old_raw_intent", "day-old-raw-intent-generation");
    store.identity().put_key(&key).await.unwrap();
    let journal = Arc::new(RecoveryJournal::default());
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal.clone()).await.unwrap();
    kept_raw_intent(&gov, &key.id, FIRST_INPUT).await;
    let intent = gov.recovery().list(None, 10).await.unwrap().pop().unwrap();
    assert_eq!(intent.state, RecoveryState::Intent);
    gov.backdate_recovery_send(intent.operation_id);
    gov.flush_budgets().await;
    let states: Vec<RecoveryState> = journal
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.operation_id == intent.operation_id)
        .map(|event| event.state)
        .collect();
    assert!(
        !states.contains(&RecoveryState::LandedUnknown),
        "{states:?}"
    );
    assert!(states.contains(&RecoveryState::Settled), "{states:?}");
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT),
        "the resend replays; the intent applies once"
    );
}

#[derive(Default)]
struct RecoveryJournal(std::sync::Mutex<Vec<super::super::recovery::RecoveryEvent>>);
#[async_trait::async_trait]
impl super::super::recovery::RecoverySink for RecoveryJournal {
    async fn replay(
        &self,
    ) -> Result<Vec<super::super::recovery::RecoveryEvent>, super::super::recovery::RecoveryError>
    {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn persist(
        &self,
        event: &super::super::recovery::RecoveryEvent,
    ) -> Result<(), super::super::recovery::RecoveryError> {
        let mut events = self.0.lock().unwrap();
        if !events.contains(event) {
            events.push(event.clone());
        }
        Ok(())
    }
    async fn verify_origin(
        &self,
        event: &super::super::recovery::RecoveryEvent,
    ) -> Result<(), super::super::recovery::RecoveryError> {
        use super::super::recovery::RecoveryError;

        self.replay_selections().await?;
        let events = self.0.lock().unwrap();
        let genesis = events
            .iter()
            .find(|selected| selected.operation_id == event.operation_id && selected.revision == 0)
            .unwrap_or(event);
        if (event.revision == 0 && event != genesis)
            || event.origin_reference()? != genesis.origin_reference()?
            || event.kind != genesis.kind
            || event.body_fingerprint != genesis.body_fingerprint
            || event.first_sent_at_ms != genesis.first_sent_at_ms
        {
            return Err(RecoveryError::Conflict("child identity changed".into()));
        }
        let Some(origin) = genesis.origin_reference()? else {
            return Ok(());
        };
        let parent = events
            .iter()
            .find(|parent| {
                parent.operation_id == origin.operation_id
                    && parent.fingerprint().ok() == Some(origin.event_fingerprint)
            })
            .ok_or_else(|| RecoveryError::Invalid("origin is not selected".into()))?;
        parent.authorizes_child(genesis)
    }
}

/// Fixture (G11): the old unknown is a raw Intent the previous process kept and sent itself
/// (`kept_raw_intent`), as an older 1.6.0 process kept every ordinary flush; the fresh positive
/// usage after the restart is the ordinary tick write. The expectations are unchanged.
#[tokio::test]
async fn ordinary_product_flush_quarantines_old_unknown_and_continues_fresh_positive_usage() {
    use super::super::recovery::{RecoveryResolution, RecoveryState, RecoveryVerdict};
    let store = Arc::new(FlakyStore::new().await);
    store.lose_usage_reply.store(true, Ordering::SeqCst);
    let key = sample_key("vk_durable_unknown_commit", "durable-unknown-generation");
    store.identity().put_key(&key).await.unwrap();
    let journal = Arc::new(RecoveryJournal::default());
    let original = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    original
        .attach_recovery_sink(journal.clone())
        .await
        .unwrap();
    kept_raw_intent(&original, &key.id, FIRST_INPUT).await;
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT)
    );
    let intent = original
        .recovery()
        .list(None, 10)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(intent.state, RecoveryState::Intent);
    drop(original);

    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    gov.attach_recovery_sink(journal).await.unwrap();
    let cost = flat_cost(0);
    gov.hydrate_budgets_async(&cost, crate::store::now())
        .await
        .unwrap();
    gov.resume_raw_recovery().await.unwrap();
    let unknown = gov.recovery_event(intent.operation_id).unwrap();
    assert_eq!(unknown.state, RecoveryState::LandedUnknown);
    accrue_plain(&gov, &key.id, LATER_INPUT);
    gov.flush_budgets().await;
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT + LATER_INPUT)
    );

    {
        let mut cells = gov.budget.write(&key.id);
        let cell = cells.get_mut(key.id.as_str()).unwrap();
        cell.mutate(|cell| {
            let units = &mut cell
                .lanes
                .iter_mut()
                .find(|model| &*model.lane == MODEL)
                .unwrap()
                .cur;
            let n = units.get_mut("input").unwrap();
            *n = n.checked_sub(whole_count(FIRST_INPUT)).unwrap();
            cell.dirty = true;
        });
    }
    gov.flush_budgets().await;
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(FIRST_INPUT + LATER_INPUT),
        "dependent negative remains quarantined while fresh positive has posted"
    );
    let selected = gov.recovery_event(intent.operation_id).unwrap();
    let resolution = RecoveryResolution {
        operation_id: intent.operation_id,
        body_fingerprint: intent.body_fingerprint,
        expected_revision: selected.revision,
        verdict: RecoveryVerdict::Landed,
        sender_quiesced: true,
        backend_quiesced: true,
        actor: "operator".into(),
        reason: "original backend receipt confirmed after sender retirement".into(),
    };
    let settled = gov
        .recovery()
        .resolve(&cost, resolution.clone())
        .await
        .unwrap();
    assert_eq!(settled.state, RecoveryState::Settled);
    let audit: json::Value =
        json::parse_value(&gov.recovery_event(intent.operation_id).unwrap().payload).unwrap();
    assert_eq!(audit["verdict"]["sender_quiesced"], true);
    assert_eq!(audit["verdict"]["backend_quiesced"], true);
    gov.recovery().resolve(&cost, resolution).await.unwrap();
    assert_eq!(
        store
            .ledger()
            .get_usage(&key.id, 0)
            .await
            .unwrap()
            .tokens_for_whole_test(MODEL),
        Some(LATER_INPUT)
    );
}
