// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::persistence::facade::{Limits, WriterAuthority};
use busbar_contract::persistence::{
    control, BackendInfo, Call, ClockObservation, DatasetId, Durability, PersistenceBackend,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

#[derive(Default)]
pub(crate) struct State {
    rows: BTreeMap<Address, Secret<Vec<u8>>>,
    receipts: HashMap<[u8; 16], [u8; 32]>,
    pub(crate) sent: Vec<PreparedCandidate>,
    generations: HashMap<[u8; 16], u64>,
}
#[derive(Default)]
pub(crate) struct Backend {
    pub(crate) state: Mutex<State>,
    pub(crate) lose_reply: AtomicBool,
    pub(crate) hang: AtomicBool,
    lose_call: std::sync::atomic::AtomicUsize,
    /// Full PRICES snapshot passes (first scan page of the namespace).
    prices_scans: std::sync::atomic::AtomicUsize,
    delay_price_scan: AtomicBool,
    /// Reads that probe a namespace generation (guards_hold).
    generation_reads: std::sync::atomic::AtomicUsize,
    /// Fail this many generation probes with Unavailable.
    fail_generation_reads: std::sync::atomic::AtomicUsize,
}
impl PersistenceBackend for Backend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            dataset: DatasetId([1; 16]),
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: busbar_contract::persistence::PHYSICAL_VERSION,
            durability: Durability::Local,
        }
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            if request
                .addresses
                .iter()
                .any(|at| at.namespace == control::GENERATION_NAMESPACE.0)
            {
                self.generation_reads.fetch_add(1, Ordering::SeqCst);
                if self
                    .fail_generation_reads
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Err(Failure::Unavailable);
                }
            }
            let state = self.state.lock().unwrap();
            Ok(ReadResult::Values {
                observed_at: ClockObservation {
                    authority: [3; 16],
                    unix_seconds: 10,
                },
                values: request
                    .addresses
                    .iter()
                    .map(|at| {
                        if at.namespace == control::GENERATION_NAMESPACE.0 {
                            let namespace: [u8; 16] = at.key.as_slice().try_into().unwrap();
                            state
                                .generations
                                .get(&namespace)
                                .map(|v| Secret::new(v.to_le_bytes().to_vec()))
                        } else if at.namespace == control::NAMESPACE.0 {
                            let bytes = if at.key == control::DATASET_KEY {
                                control::Dataset {
                                    id: DatasetId([1; 16]),
                                    writer_epoch: 2,
                                }
                                .encode()
                                .unwrap()
                                .to_vec()
                            } else {
                                control::Writer {
                                    retired_through: 2,
                                    admitted_through: 3,
                                }
                                .encode()
                                .unwrap()
                                .to_vec()
                            };
                            Some(Secret::new(bytes))
                        } else {
                            state.rows.get(at).cloned()
                        }
                    })
                    .collect(),
            })
        })
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> Call<'_, busbar_contract::persistence::Page> {
        Box::pin(async move {
            if request.namespace == PRICES && request.after.is_none() {
                self.prices_scans.fetch_add(1, Ordering::SeqCst);
                if self.delay_price_scan.load(Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                }
            }
            let state = self.state.lock().unwrap();
            let generation = state
                .generations
                .get(&request.namespace.0)
                .copied()
                .unwrap_or(0);
            if request.generation.is_some_and(|n| n != generation) {
                return Err(Failure::StaleScan);
            }
            let seal = crate::seal::lend();
            let mut bytes = 0;
            let mut rows = Vec::new();
            let mut more = false;
            for (at, value) in &state.rows {
                if at.namespace != request.namespace.0
                    || !at.key.starts_with(&request.prefix)
                    || request.after.as_ref().is_some_and(|key| key >= &at.key)
                {
                    continue;
                }
                bytes += at.key.len() + value.expose(&seal).len();
                if rows.len() == request.max_items || bytes > request.max_bytes {
                    more = true;
                    break;
                }
                rows.push((at.clone(), value.clone()));
            }
            Ok(busbar_contract::persistence::Page {
                generation,
                next: if more {
                    rows.last().map(|(at, _)| at.key.clone())
                } else {
                    None
                },
                rows,
            })
        })
    }
    fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async { Err(Failure::Unavailable) })
    }
    fn commit(
        &self,
        prepared: PreparedCandidate,
        _key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        self.state.lock().unwrap().sent.push(prepared.clone());
        Box::pin(async move {
            if self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let mut state = self.state.lock().unwrap();
            let candidate = prepared.candidate();
            if let Some(digest) = state.receipts.get(&candidate.id.operation) {
                return Ok(if *digest == prepared.fingerprint() {
                    Decision::Applied(candidate.result.clone())
                } else {
                    Decision::OpIdConflict
                });
            }
            for predicate in &candidate.predicates {
                let generated;
                let found = if predicate.address.namespace == control::GENERATION_NAMESPACE.0 {
                    let namespace: [u8; 16] = predicate.address.key.as_slice().try_into().unwrap();
                    generated = state
                        .generations
                        .get(&namespace)
                        .map(|v| Secret::new(v.to_le_bytes().to_vec()));
                    generated.as_ref()
                } else {
                    state.rows.get(&predicate.address)
                };
                let matches = match &predicate.expected {
                    ExpectedValue::Absent => found.is_none(),
                    ExpectedValue::Exact(bytes) => found == Some(bytes),
                };
                if !matches {
                    return Ok(Decision::ConditionConflict);
                }
            }
            let mut changed = BTreeSet::new();
            for mutation in &candidate.mutations {
                match mutation {
                    Mutation::Put { address, value } => {
                        changed.insert(address.namespace);
                        state.rows.insert(address.clone(), value.clone());
                    }
                    Mutation::Delete(at) => {
                        changed.insert(at.namespace);
                        state.rows.remove(at);
                    }
                    Mutation::DeleteRange {
                        namespace,
                        prefix,
                        exact_key_length,
                    } => {
                        changed.insert(namespace.0);
                        state.rows.retain(|at, _| {
                            !(at.namespace == namespace.0
                                && at.key.starts_with(prefix)
                                && at.key.len() as u64 == *exact_key_length)
                        });
                    }
                }
            }
            for namespace in changed {
                *state.generations.entry(namespace).or_default() += 1;
            }
            state
                .receipts
                .insert(candidate.id.operation, prepared.fingerprint());
            let call_number = state.sent.len();
            if self.lose_reply.swap(false, Ordering::SeqCst)
                || self
                    .lose_call
                    .compare_exchange(call_number, 0, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Err(Failure::Unknown);
            }
            Ok(Decision::Applied(candidate.result.clone()))
        })
    }
}
pub(crate) async fn attach(backend: Arc<Backend>) -> CoreStore {
    attach_writer(backend, [4; 16]).await
}
async fn attach_writer(backend: Arc<Backend>, writer: [u8; 16]) -> CoreStore {
    CoreStore::attach(
        backend,
        WriterAuthority {
            writer_epoch: 2,
            writer,
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 16,
            conflict_retries: 2,
            scan_items: 2,
            scan_bytes: 32768,
        },
    )
    .await
    .unwrap()
}
fn key(time: u64) -> EntryKey {
    EntryKey::new(time, [5; 8], 0)
}
pub(super) fn entry(time: u64, base: Option<EntryKey>) -> StoredEntry {
    StoredEntry {
        key: key(time),
        effective_from: if base.is_none() { 0 } else { time },
        effective_until: None,
        appended_at: time,
        author: if base.is_none() {
            EntryAuthor::Opening {}
        } else {
            EntryAuthor::Change
        },
        actor: "reload by operator".into(),
        base,
        writer: 42,
        set_fields: vec!["per_request_fee".into()],
        rate_card: RateCardFields {
            per_request_fee: time as i64,
            ..RateCardFields::default()
        },
        correction: Some(vec![0, 128, 255, 1]),
    }
}
fn amendment(time: u64, base: EntryKey, from: u64, until: u64) -> StoredEntry {
    StoredEntry {
        effective_from: from,
        effective_until: Some(until),
        author: EntryAuthor::Amend {
            reason: "ab".repeat(32),
        },
        ..entry(time, Some(base))
    }
}
async fn applied(prices: &Prices<'_>, mut plan: PricePlan) {
    assert_eq!(prices.submit(&mut plan).await.unwrap(), Outcome::Applied);
}
async fn opening(prices: &Prices<'_>) {
    applied(prices, prices.prepare(entry(1, None), true).await.unwrap()).await;
    applied(
        prices,
        prices
            .authorize_activation(key(1), Activation { effective_from: 0 })
            .await
            .unwrap(),
    )
    .await;
    applied(prices, prices.activate(key(1)).await.unwrap()).await;
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn unknown_keeps_exact_operation_and_never_grants_publication() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let prices = store.prices();
    opening(&prices).await;
    applied(
        &prices,
        prices.prepare(entry(2, Some(key(1))), true).await.unwrap(),
    )
    .await;
    applied(
        &prices,
        prices
            .authorize_activation(
                key(2),
                Activation {
                    effective_from: 100,
                },
            )
            .await
            .unwrap(),
    )
    .await;
    let mut plan = prices.activate(key(2)).await.unwrap();
    let fingerprint = plan.candidate.fingerprint();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(matches!(
        prices.submit(&mut plan).await.unwrap(),
        Outcome::Pending(_)
    ));
    assert!(plan.publication().is_none());
    assert!(plan.pending_id().is_some());
    assert_eq!(prices.submit(&mut plan).await.unwrap(), Outcome::Applied);
    assert_eq!(plan.publication().unwrap().entry, entry(2, Some(key(1))));
    assert_eq!(
        plan.publication()
            .unwrap()
            .activation
            .unwrap()
            .effective_from,
        100
    );
    let state = backend.state.lock().unwrap();
    let sent = &state.sent;
    assert_eq!(sent[sent.len() - 2].fingerprint(), fingerprint);
    assert_eq!(sent[sent.len() - 1].fingerprint(), fingerprint);
    assert_eq!(
        sent[sent.len() - 2].candidate().id,
        sent[sent.len() - 1].candidate().id
    );
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn restart_retains_activation_and_retirement_boundaries_and_provenance() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let prices = store.prices();
    opening(&prices).await;
    let original = entry(2, Some(key(1)));
    applied(
        &prices,
        prices.prepare(original.clone(), true).await.unwrap(),
    )
    .await;
    applied(
        &prices,
        prices
            .authorize_activation(
                key(2),
                Activation {
                    effective_from: 200,
                },
            )
            .await
            .unwrap(),
    )
    .await;
    let restarted = attach(backend.clone()).await;
    let recovered = restarted.prices().snapshot().await.unwrap();
    assert_eq!(recovered.entries.len(), 1);
    assert_eq!(recovered.intents[&key(2)].entry, original);
    assert_eq!(recovered.intents[&key(2)].phase, Phase::Activating);
    assert_eq!(
        recovered.intents[&key(2)]
            .activation
            .unwrap()
            .effective_from,
        200
    );
    assert!(matches!(
        restarted.prices().authorize_retirement(key(2)).await,
        Err(Error::WrongPhase)
    ));
    applied(
        &restarted.prices(),
        restarted.prices().activate(key(2)).await.unwrap(),
    )
    .await;
    applied(
        &restarted.prices(),
        restarted
            .prices()
            .prepare(entry(3, Some(key(2))), true)
            .await
            .unwrap(),
    )
    .await;
    backend.lose_reply.store(true, Ordering::SeqCst);
    let mut retirement = restarted
        .prices()
        .authorize_retirement(key(3))
        .await
        .unwrap();
    assert!(matches!(
        restarted.prices().submit(&mut retirement).await.unwrap(),
        Outcome::Pending(_)
    ));
    assert!(matches!(
        restarted
            .prices()
            .authorize_activation(
                key(3),
                Activation {
                    effective_from: 300
                }
            )
            .await,
        Err(Error::WrongPhase)
    ));
    assert_eq!(
        restarted.prices().snapshot().await.unwrap().intents[&key(3)].phase,
        Phase::Retiring
    );
    assert_eq!(
        restarted.prices().submit(&mut retirement).await.unwrap(),
        Outcome::Applied
    );
    applied(
        &restarted.prices(),
        restarted.prices().retire(key(3)).await.unwrap(),
    )
    .await;
    let recovered = restarted.prices().snapshot().await.unwrap();
    assert!(!recovered.entries.contains_key(&key(3)));
    assert_eq!(recovered.intents[&key(3)].phase, Phase::Retired);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn competing_heads_conflict_and_actual_base_is_preserved() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let prices = store.prices();
    opening(&prices).await;
    for n in [2, 3] {
        applied(
            &prices,
            prices.prepare(entry(n, Some(key(1))), true).await.unwrap(),
        )
        .await;
        applied(
            &prices,
            prices
                .authorize_activation(
                    key(n),
                    Activation {
                        effective_from: n * 100,
                    },
                )
                .await
                .unwrap(),
        )
        .await;
    }
    let mut first = prices.activate(key(2)).await.unwrap();
    let mut second = prices.activate(key(3)).await.unwrap();
    assert_eq!(prices.submit(&mut first).await.unwrap(), Outcome::Applied);
    assert_eq!(prices.submit(&mut second).await.unwrap(), Outcome::Conflict);
    assert!(second.publication().is_none());
    // A definitive conflict permits planning against the new head. Provenance
    // still names this node's actual predecessor, not the fleet's newest card.
    applied(&prices, prices.activate(key(3)).await.unwrap()).await;
    assert_eq!(
        prices.snapshot().await.unwrap().entries[&key(3)].base,
        Some(key(1))
    );
    let mut next = prices.prepare(entry(4, Some(key(1))), true).await.unwrap();
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .insert(at(b'E', Some(key(1))), Secret::new(entry(99, None).value()));
    assert_eq!(prices.submit(&mut next).await.unwrap(), Outcome::Conflict);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn strict_restart_refuses_unknown_metadata_and_missing_body() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    opening(&store.prices()).await;
    let status_address = at(b'S', Some(key(1)));
    let original = backend.state.lock().unwrap().rows[&status_address].clone();
    let mut value: json::Value = decode(&original).unwrap();
    value["unexpected"] = json::json!(true);
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .insert(status_address.clone(), encode(&value).unwrap());
    assert!(matches!(
        store.prices().snapshot().await,
        Err(Error::Corrupt)
    ));
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .insert(status_address, original);
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .remove(&at(b'E', Some(key(1))));
    assert!(matches!(
        store.prices().snapshot().await,
        Err(Error::Corrupt)
    ));
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn raw_price_records_exceed_legacy_limit_and_keep_signed_envelope() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend).await;
    let mut original = entry(1, None);
    original.actor = "a".repeat(2048);
    original.correction = Some((0..4096).map(|i| i as u8).collect());
    let mut plan = store
        .prices()
        .prepare(original.clone(), false)
        .await
        .unwrap();
    assert!(plan.publication().is_none());
    assert_eq!(
        store.prices().submit(&mut plan).await.unwrap(),
        Outcome::Applied
    );
    assert_eq!(plan.publication().unwrap().entry, original);
    assert_eq!(
        store.prices().snapshot().await.unwrap().entries[&key(1)],
        original
    );
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn cancellation_retains_native_candidate_before_crossing() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let mut plan = store.prices().prepare(entry(1, None), false).await.unwrap();
    backend.hang.store(true, Ordering::SeqCst);
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(10),
        store.prices().submit(&mut plan)
    )
    .await
    .is_err());
    let id = plan.pending_id().unwrap();
    assert!(plan.publication().is_none());
    backend.hang.store(false, Ordering::SeqCst);
    assert_eq!(
        store.prices().submit(&mut plan).await.unwrap(),
        Outcome::Applied
    );
    let sent = &backend.state.lock().unwrap().sent;
    assert_eq!(sent[0].candidate().id.operation, id.0);
    assert_eq!(sent[0].fingerprint(), sent[1].fingerprint());
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn historical_projection_uses_cutover_bounded_amendments_and_node_ownership() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend).await;
    let prices = store.prices();
    opening(&prices).await;
    let mut foreign = entry(2, Some(key(1)));
    foreign.writer = 43;
    applied(&prices, prices.prepare(foreign, true).await.unwrap()).await;
    applied(
        &prices,
        prices
            .authorize_activation(
                key(2),
                Activation {
                    effective_from: 200,
                },
            )
            .await
            .unwrap(),
    )
    .await;
    applied(&prices, prices.activate(key(2)).await.unwrap()).await;
    let mut amendment = entry(3, Some(key(1)));
    amendment.author = EntryAuthor::Amend {
        reason: "ab".repeat(32),
    };
    amendment.effective_from = 50;
    amendment.effective_until = Some(75);
    applied(&prices, prices.prepare(amendment, false).await.unwrap()).await;
    let snapshot = prices.snapshot().await.unwrap();
    let convert = |card: &RateCardFields| RateCard::absent(card.per_request_fee);
    let fleet = snapshot.history(convert);
    assert_eq!(fleet.current().entry_at(49).unwrap().key(), key(1));
    assert_eq!(fleet.current().entry_at(50).unwrap().key(), key(3));
    assert_eq!(fleet.current().entry_at(74).unwrap().key(), key(3));
    assert_eq!(fleet.current().entry_at(75).unwrap().key(), key(1));
    assert_eq!(fleet.current().entry_at(199).unwrap().key(), key(1));
    assert_eq!(fleet.current().entry_at(200).unwrap().key(), key(2));
    let node = snapshot.node_history(42, Some(key(1)), convert);
    assert_eq!(node.current().entry_at(200).unwrap().key(), key(1));
    assert_eq!(node.current().entry_at(50).unwrap().key(), key(3));
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn amendments_from_two_writers_guard_the_whole_window_and_keep_applied_replay() {
    use busbar_kernel_ledger::cost::PlaneFees;

    let backend = Arc::new(Backend::default());
    let first = attach(backend.clone()).await;
    let second = attach_writer(backend.clone(), [7; 16]).await;
    let first = first.prices();
    let second = second.prices();
    opening(&first).await;

    // Both amendments are lower than an unrelated head, so appending either
    // one leaves H and the original price's bytes untouched.
    let mut future = entry(90, Some(key(1)));
    future.effective_from = 200;
    applied(&first, first.prepare(future, false).await.unwrap()).await;

    let mut flat_fee = amendment(2, key(1), 50, 75);
    flat_fee.rate_card.per_request_fee = 10;
    let mut plane_fee = amendment(3, key(1), 25, 100);
    plane_fee.writer = 7;
    plane_fee.rate_card.per_request_fee = 1;
    plane_fee.rate_card.plane_fees.insert(
        "llm".into(),
        PlaneFees {
            per_request: 4,
            per_session: 0,
        },
    );
    let mut flat_fee_plan = first.prepare(flat_fee, false).await.unwrap();
    let mut plane_fee_plan = second.prepare(plane_fee.clone(), false).await.unwrap();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(matches!(
        first.submit(&mut flat_fee_plan).await.unwrap(),
        Outcome::Pending(_)
    ));
    assert!(flat_fee_plan.publication().is_none());
    let original = backend.state.lock().unwrap().sent.last().unwrap().clone();

    assert_eq!(
        second.submit(&mut plane_fee_plan).await.unwrap(),
        Outcome::Conflict
    );
    assert!(matches!(
        second.prepare(plane_fee.clone(), false).await,
        Err(Error::StaleAmendment)
    ));
    assert!(matches!(
        second.prepare(amendment(0, key(1), 100, 150), false).await,
        Err(Error::StaleAmendment)
    ));

    // The original is still the sole price immediately after the first edit.
    plane_fee.effective_from = 75;
    applied(&second, second.prepare(plane_fee, false).await.unwrap()).await;
    assert_eq!(
        first.submit(&mut flat_fee_plan).await.unwrap(),
        Outcome::Applied
    );
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(original.candidate().id, replay.candidate().id);
    assert_eq!(original.fingerprint(), replay.fingerprint());
    assert_eq!(flat_fee_plan.publication().unwrap().entry.key, key(2));

    let snapshot = first.snapshot().await.unwrap();
    assert_eq!(snapshot.head, Some(key(90)));
    let history = snapshot.history(runtime_rates);
    let view = history.current();
    assert_eq!(view.rate_card_at(74).unwrap().0, key(2));
    assert_eq!(view.rate_card_at(74).unwrap().1.fee(), 10);
    assert_eq!(view.rate_card_at(75).unwrap().0, key(3));
    assert_eq!(
        snapshot.entries[&key(3)].rate_card.plane_fees["llm"].per_request,
        4
    );
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn void_is_future_only_and_retains_audit_without_deleting_entry() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend).await;
    let prices = store.prices();
    opening(&prices).await;
    applied(
        &prices,
        prices.prepare(entry(2, Some(key(1))), true).await.unwrap(),
    )
    .await;
    applied(
        &prices,
        prices
            .authorize_activation(
                key(2),
                Activation {
                    effective_from: 200,
                },
            )
            .await
            .unwrap(),
    )
    .await;
    applied(&prices, prices.activate(key(2)).await.unwrap()).await;
    let record = VoidRecord {
        voided: key(2).hex(),
        voider: 42,
        at_ms: 100,
        actor: "operator".into(),
        why: "void".into(),
    };
    assert!(matches!(
        prices.void(record.clone(), 200).await,
        Err(Error::WrongPhase)
    ));
    applied(&prices, prices.void(record.clone(), 100).await.unwrap()).await;
    let snapshot = prices.snapshot().await.unwrap();
    assert_eq!(snapshot.voids, vec![record]);
    assert!(snapshot.entries.contains_key(&key(2)));
    let history = snapshot.history(|card| RateCard::absent(card.per_request_fee));
    assert_eq!(history.current().entry_at(200).unwrap().key(), key(1));
}

fn runtime_rates(card: &RateCardFields) -> RateCard {
    RateCard::absent(card.per_request_fee)
}
pub(super) async fn runtime_book(
    backend: Arc<Backend>,
) -> (Arc<CoreStore>, Arc<runtime::PriceTableStore>) {
    let store = Arc::new(attach(backend).await);
    let book = runtime::PriceTableStore::new(store.clone(), 42, runtime_rates).unwrap();
    book.boot(
        &RateCardFields {
            per_request_fee: 1,
            ..RateCardFields::default()
        },
        "original boot",
        Vec::new(),
    )
    .await
    .unwrap();
    (store, book)
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_drops_a_definitively_stale_amendment_and_refreshes_the_window() {
    let backend = Arc::new(Backend::default());
    let (_, book) = runtime_book(backend.clone()).await;
    book.stop_background().await.unwrap();
    let (base, card) = book.own().unwrap();
    let second = attach_writer(backend.clone(), [7; 16]).await;
    let second = second.prices();
    let mut foreign = amendment(base.t_ms() + 1, base, 50, 75);
    foreign.writer = 7;
    let foreign_key = foreign.key;
    applied(&second, second.prepare(foreign, false).await.unwrap()).await;

    assert_eq!(book.rate_card_at(50).unwrap().0, base);
    let sent = backend.state.lock().unwrap().sent.len();
    let refusal = book
        .amend_from((50, 75), Some(base), card, [7; 32], "stale operator")
        .await
        .unwrap_err();
    assert!(refusal.contains("sole rate card"));
    assert_eq!(book.pending(), None);
    assert!(!book.has_unconfirmed_operations());
    book.retry_pending().await.unwrap();
    assert_eq!(backend.state.lock().unwrap().sent.len(), sent);
    assert!(book.rescan(None).await.unwrap());
    assert_eq!(book.rate_card_at(50).unwrap().0, foreign_key);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_activation_unknown_and_rescan_cannot_publish_before_generation_commit() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let original = book.own().unwrap().0;
    let card = RateCardFields {
        per_request_fee: 2,
        ..RateCardFields::default()
    };
    let prepared = book
        .prepare(&card, "reload by original operator")
        .await
        .unwrap();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(prepared.confirm_activation().await.is_err());
    let sent = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(book.own().unwrap().0, original);
    book.rescan(None).await.unwrap();
    assert_eq!(book.history().unwrap().len(), 1);
    let prepared = book
        .prepare(&card, "retry must not rewrite actor")
        .await
        .unwrap();
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(sent.fingerprint(), replay.fingerprint());
    assert_eq!(sent.candidate().id, replay.candidate().id);
    let confirmed = prepared.confirm_activation().await.unwrap();
    book.rescan(None).await.unwrap();
    assert_eq!(book.own().unwrap().0, original);
    assert_eq!(book.history().unwrap().len(), 1);
    let key = confirmed.commit();
    assert_eq!(book.own().unwrap(), (key, card));
    assert_eq!(
        book.entry(&key).unwrap().actor,
        "reload by original operator"
    );
    let snapshot = store.prices().snapshot().await.unwrap();
    assert_eq!(snapshot.intents[&key].phase, Phase::Active);
    assert!(snapshot.activations.contains_key(&key));
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_uncertain_retirement_finishes_before_superseding_original() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let rejected = RateCardFields {
        per_request_fee: 2,
        ..RateCardFields::default()
    };
    drop(
        book.prepare(&rejected, "original inert preparation")
            .await
            .unwrap(),
    );
    let retired = book.pending().unwrap();
    let replacement = RateCardFields {
        per_request_fee: 3,
        ..RateCardFields::default()
    };
    assert!(book.prepare(&replacement, "ordinary apply").await.is_err());
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(book
        .prepare_recovery(&replacement, "explicit reload")
        .await
        .is_err());
    let original = backend.state.lock().unwrap().sent.last().unwrap().clone();
    // Retrying the old values must resolve retirement rather than activate them.
    assert!(book.prepare(&rejected, "old values retried").await.is_err());
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(original.fingerprint(), replay.fingerprint());
    assert_eq!(original.candidate().id, replay.candidate().id);
    let prepared = book
        .prepare_recovery(&replacement, "explicit reload")
        .await
        .unwrap();
    prepared.confirm_activation().await.unwrap().commit();
    let snapshot = store.prices().snapshot().await.unwrap();
    assert_eq!(snapshot.intents[&retired].phase, Phase::Retired);
    assert_eq!(
        snapshot.intents[&retired].entry.actor,
        "original inert preparation"
    );
    assert!(!snapshot.activations.contains_key(&retired));
    assert!(!snapshot.entries.contains_key(&retired));
    assert_eq!(book.own().unwrap().1, replacement);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_cancellation_retries_the_exact_native_plan_and_keeps_provenance() {
    let backend = Arc::new(Backend::default());
    let (_, book) = runtime_book(backend.clone()).await;
    let original = book.own().unwrap().0;
    let card = RateCardFields {
        per_request_fee: 4,
        ..RateCardFields::default()
    };
    backend.hang.store(true, Ordering::SeqCst);
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(10),
        book.prepare(&card, "cancelled original actor")
    )
    .await
    .is_err());
    let held = backend.state.lock().unwrap().sent.last().unwrap().clone();
    backend.hang.store(false, Ordering::SeqCst);
    let prepared = book.prepare(&card, "retry actor").await.unwrap();
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(held.fingerprint(), replay.fingerprint());
    assert_eq!(held.candidate().id, replay.candidate().id);
    assert_eq!(book.own().unwrap().0, original);
    let key = prepared.confirm_activation().await.unwrap().commit();
    assert_eq!(book.entry(&key).unwrap().actor, "cancelled original actor");
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_unknown_final_activation_stays_private_until_its_applied_receipt() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let original = book.own().unwrap().0;
    let card = RateCardFields {
        per_request_fee: 5,
        ..RateCardFields::default()
    };
    let prepared = book
        .prepare(&card, "final activation original")
        .await
        .unwrap();
    let activation_call = backend.state.lock().unwrap().sent.len() + 2;
    backend.lose_call.store(activation_call, Ordering::SeqCst);
    assert!(prepared.confirm_activation().await.is_err());
    let unknown = backend.state.lock().unwrap().sent.last().unwrap().clone();
    let key = book.pending().unwrap();
    assert_eq!(
        store.prices().snapshot().await.unwrap().intents[&key].phase,
        Phase::Active
    );
    book.rescan(None).await.unwrap();
    assert_eq!(book.own().unwrap().0, original);
    assert_eq!(book.history().unwrap().len(), 1);
    let prepared = book.prepare(&card, "retry").await.unwrap();
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(unknown.fingerprint(), replay.fingerprint());
    assert_eq!(unknown.candidate().id, replay.candidate().id);
    let confirmed = prepared.confirm_activation().await.unwrap();
    assert_eq!(book.own().unwrap().0, original);
    assert_eq!(confirmed.commit(), key);
    assert_eq!(book.own().unwrap().1, card);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_unknown_void_readback_does_not_publish_or_rewrite_its_original() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let base = book.own().unwrap().0;
    let time = crate::store::now_ms() + 60_000;
    let mut future = entry(time, Some(base));
    future.rate_card.per_request_fee = 7;
    let key = future.key;
    applied(
        &store.prices(),
        store.prices().prepare(future, false).await.unwrap(),
    )
    .await;
    book.rescan(None).await.unwrap();
    assert_eq!(
        book.history()
            .unwrap()
            .current()
            .entry_at(time)
            .unwrap()
            .key(),
        key
    );
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(book.void(key, "original void actor").await.is_err());
    let unknown = backend.state.lock().unwrap().sent.last().unwrap().clone();
    book.rescan(None).await.unwrap();
    assert_eq!(
        book.history()
            .unwrap()
            .current()
            .entry_at(time)
            .unwrap()
            .key(),
        key
    );
    book.void(key, "retry must keep actor").await.unwrap();
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(unknown.fingerprint(), replay.fingerprint());
    assert_eq!(unknown.candidate().id, replay.candidate().id);
    assert_ne!(
        book.history()
            .unwrap()
            .current()
            .entry_at(time)
            .unwrap()
            .key(),
        key
    );
    assert_eq!(
        store.prices().snapshot().await.unwrap().voids[0].actor,
        "original void actor"
    );
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_serving_boot_refuses_historical_import_without_writing() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone()).await);
    let book = runtime::PriceTableStore::new(store, 42, runtime_rates).unwrap();
    let historical = entry(1, None);
    assert!(book
        .boot(
            &historical.rate_card,
            "serving boot",
            vec![historical.clone()]
        )
        .await
        .is_err());
    assert!(backend.state.lock().unwrap().sent.is_empty());
    assert!(book.history().is_none());
    assert!(!book.is_loaded());
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn runtime_boot_keeps_unknown_original_across_an_interrupted_wait() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone()).await);
    let book = runtime::PriceTableStore::new(store, 42, runtime_rates).unwrap();
    let card = RateCardFields {
        per_request_fee: 7,
        ..Default::default()
    };
    backend.lose_reply.store(true, Ordering::SeqCst);
    let boot = book.boot(&card, "original boot", Vec::new());
    tokio::pin!(boot);
    assert!(futures::poll!(&mut boot).is_pending());
    let original = backend.state.lock().unwrap().sent.last().unwrap().clone();
    let key = book.pending().expect("boot retains the original candidate");
    assert!(
        book.history().is_none_or(|history| history.is_empty()),
        "an unknown original grants no publication"
    );
    boot.await.unwrap();
    let sent = backend.state.lock().unwrap().sent.clone();
    assert!(sent.len() >= 2);
    assert_eq!(sent[1].candidate().id, original.candidate().id);
    assert_eq!(sent[1].fingerprint(), original.fingerprint());
    assert_eq!(book.own().unwrap().0, key);
    assert_eq!(book.entries().len(), 1);
    assert!(book.pending().is_none());
    book.stop_background().await.unwrap();
}

fn counts(backend: &Backend) -> (usize, usize) {
    (
        backend.prices_scans.load(Ordering::SeqCst),
        backend.generation_reads.load(Ordering::SeqCst),
    )
}

async fn foreign_future_entry(store: &CoreStore, time: u64, base: EntryKey) -> EntryKey {
    let mut future = entry(time, Some(base));
    future.rate_card.per_request_fee = i64::try_from(time % 1000).unwrap() + 3;
    let key = future.key;
    applied(
        &store.prices(),
        store.prices().prepare(future, false).await.unwrap(),
    )
    .await;
    key
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test(start_paused = true)]
async fn price_rescan_deadline_preserves_the_published_history_for_retry() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    book.stop_background().await.unwrap();
    let base = book.own().unwrap().0;
    let at = crate::store::now_ms() + 60_000;
    let foreign = foreign_future_entry(&store, at, base).await;
    let published = book.history().unwrap();

    let before = counts(&backend);
    let expired = tokio::time::Instant::now().into_std();
    assert_eq!(
        book.rescan(Some(expired)).await.unwrap_err(),
        "price history rescan timed out"
    );
    assert_eq!(counts(&backend), before, "an expired scan starts no I/O");

    backend.delay_price_scan.store(true, Ordering::SeqCst);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    assert_eq!(
        book.rescan(Some(deadline.into_std())).await.unwrap_err(),
        "price history rescan timed out"
    );
    assert!(tokio::time::Instant::now() < deadline + std::time::Duration::from_secs(1));
    assert_eq!(counts(&backend).0, before.0 + 1, "the Store scan started");
    assert!(Arc::ptr_eq(&book.history().unwrap(), &published));
    assert!(book.entry(&foreign).is_none());

    backend.delay_price_scan.store(false, Ordering::SeqCst);
    assert!(book.rescan(None).await.unwrap());
    assert!(book.entry(&foreign).is_some());
    assert_eq!(book.rate_card_at(at).unwrap().0, foreign);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn price_rescan_without_change_does_not_scan() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let base = book.own().unwrap().0;
    let start = crate::store::now_ms() + 60_000;
    for offset in 0..50 {
        foreign_future_entry(&store, start + offset, base).await;
    }
    assert!(book.rescan(None).await.unwrap());
    let (scans, probes) = counts(&backend);
    for _ in 0..20 {
        assert!(!book.rescan(None).await.unwrap());
    }
    let (scans_after, probes_after) = counts(&backend);
    assert_eq!(
        scans_after - scans,
        0,
        "an unchanged PRICES namespace is never rescanned"
    );
    assert_eq!(probes_after - probes, 20, "one generation probe per rescan");
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn foreign_void_triggers_rescan() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let base = book.own().unwrap().0;
    let time = crate::store::now_ms() + 60_000;
    let key = foreign_future_entry(&store, time, base).await;
    book.rescan(None).await.unwrap();
    assert!(!book.rescan(None).await.unwrap());
    let record = VoidRecord {
        voided: key.hex(),
        voider: 7,
        at_ms: crate::store::now_ms(),
        actor: "foreign operator".into(),
        why: "void".into(),
    };
    applied(
        &store.prices(),
        store
            .prices()
            .void(record, crate::store::now_ms())
            .await
            .unwrap(),
    )
    .await;
    let (scans, _) = counts(&backend);
    assert!(
        book.rescan(None).await.unwrap(),
        "a foreign void is published"
    );
    assert_eq!(counts(&backend).0 - scans, 1, "exactly one full scan");
    assert_ne!(
        book.history()
            .unwrap()
            .current()
            .entry_at(time)
            .unwrap()
            .key(),
        key
    );
    let (scans, _) = counts(&backend);
    assert!(!book.rescan(None).await.unwrap());
    assert_eq!(counts(&backend).0 - scans, 0);
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn the_stored_history_is_read_from_the_store_not_from_this_nodes_copy() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let base = book.own().unwrap().0;
    // Another node's entry lands in the store; this node has not rescanned, so its copy lags.
    let foreign = foreign_future_entry(&store, crate::store::now_ms() + 60_000, base).await;
    assert!(book.entry(&foreign).is_none(), "the copy has not caught up");
    let stored = book.stored().await.unwrap();
    assert!(stored.entries.contains_key(&foreign));
    assert!(stored.entries.contains_key(&base));
    assert!(stored.generation.is_some());
    assert_eq!(
        stored.entries.keys().copied().collect::<Vec<_>>(),
        store
            .prices()
            .snapshot()
            .await
            .unwrap()
            .entries
            .keys()
            .copied()
            .collect::<Vec<_>>()
    );
    // Reading it changed nothing this node holds.
    assert!(book.entry(&foreign).is_none());
}

#[cfg(busbar_unit_tests = "b")]
#[tokio::test]
async fn guard_error_falls_back_to_scan() {
    let backend = Arc::new(Backend::default());
    let (store, book) = runtime_book(backend.clone()).await;
    let base = book.own().unwrap().0;
    foreign_future_entry(&store, crate::store::now_ms() + 60_000, base).await;
    book.rescan(None).await.unwrap();
    let (scans, _) = counts(&backend);
    assert!(!book.rescan(None).await.unwrap());
    assert_eq!(counts(&backend).0 - scans, 0);
    backend.fail_generation_reads.store(1, Ordering::SeqCst);
    assert!(!book.rescan(None).await.unwrap());
    assert_eq!(
        counts(&backend).0 - scans,
        1,
        "a failed probe never assumes unchanged; it runs the full scan"
    );
}

/// Every entry author as the store holds it, read back through the store's own JSON reader. A
/// migrated entry (written by the first boot after an upgrade from a journal-kept card history)
/// carries numbers inside the `kind`-tagged author; the next read must take them.
#[cfg(busbar_unit_tests = "b")]
#[test]
fn stored_entry_authors_decode_byte_for_byte() {
    let cases = [
        (r#"{"kind":"opening"}"#, EntryAuthor::Opening {}),
        (r#"{"kind":"change"}"#, EntryAuthor::Change),
        (
            r#"{"kind":"amend","reason":"ab"}"#,
            EntryAuthor::Amend {
                reason: "ab".into(),
            },
        ),
        (
            r#"{"kind":"migrated","node":7,"node_seq":3,"opening":true}"#,
            EntryAuthor::Migrated {
                node: 7,
                node_seq: 3,
                opening: true,
                reason: None,
            },
        ),
        (
            r#"{"kind":"migrated","node":7,"node_seq":4,"opening":false,"reason":"cd"}"#,
            EntryAuthor::Migrated {
                node: 7,
                node_seq: 4,
                opening: false,
                reason: Some("cd".into()),
            },
        ),
    ];
    for (stored, author) in cases {
        let read: EntryAuthor = busbar_contract::json::parse(stored.as_bytes())
            .unwrap_or_else(|error| panic!("{stored}: {error}"));
        assert_eq!(read, author);
        assert_eq!(
            busbar_contract::json::to_vec(&read).unwrap(),
            stored.as_bytes()
        );
    }
    for refused in [
        r#"{"kind":"change","node":1}"#,
        r#"{"kind":"opening","reason":"ab"}"#,
        r#"{"kind":"amend"}"#,
        r#"{"kind":"migrated","node":7,"opening":true}"#,
        r#"{"kind":"migrated","node":7,"node_seq":3,"opening":true,"extra":0}"#,
        r#"{"kind":"other"}"#,
    ] {
        assert!(
            busbar_contract::json::parse::<EntryAuthor>(refused.as_bytes()).is_err(),
            "{refused}"
        );
    }
}

/// SUMSNAP: an entry whose card records sum members is version 2 and reads back whole; an entry
/// of a card that records none stays version 1, byte for byte; a version that does not match its
/// card is refused.
#[cfg(busbar_unit_tests = "b")]
#[test]
fn an_entry_recording_sum_members_is_version_two_and_round_trips() {
    let plain = entry(5, None);
    assert!(String::from_utf8(plain.value())
        .unwrap()
        .contains("\"v\":1"));
    let mut recorded = plain.clone();
    recorded.rate_card.sums = Some(BTreeMap::from([(
        "m".to_string(),
        BTreeMap::from([(
            "widget_points".to_string(),
            vec!["widgets".to_string(), "gadgets".to_string()],
        )]),
    )]));
    let bytes = recorded.value();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.contains("\"v\":2"), "{text}");
    assert!(
        text.contains("\"sums\":{\"m\":{\"widget_points\":[\"widgets\",\"gadgets\"]}}"),
        "{text}"
    );
    assert_eq!(
        StoredEntry::from_value(recorded.key, &bytes).unwrap(),
        recorded
    );
    // The stored key of the entry's rate card is `rate_card` (1.6.0 names it whole; no release
    // stored a rate-card entry before 1.6.0, so there is no earlier key to convert).
    assert!(text.contains("\"rate_card\":{"), "{text}");
    assert!(!text.contains("\"card\":"), "{text}");
    // A version that does not match what the rate card records is refused, saying so.
    let refusal = |key: EntryKey, version: u32| {
        format!(
            "rate-card entry {key}: version {version} does not match its fields (recorded sum \
             members are version 2 exactly)"
        )
    };
    let relabelled = text.replace("\"v\":2", "\"v\":1");
    assert_eq!(
        StoredEntry::from_value(recorded.key, relabelled.as_bytes()).unwrap_err(),
        refusal(recorded.key, 1)
    );
    let relabelled = String::from_utf8(plain.value())
        .unwrap()
        .replace("\"v\":1", "\"v\":2");
    assert_eq!(
        StoredEntry::from_value(plain.key, relabelled.as_bytes()).unwrap_err(),
        refusal(plain.key, 2)
    );
}
