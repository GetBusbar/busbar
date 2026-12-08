// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::persistence::facade::{Limits, WriterAuthority};
use busbar_contract::persistence::{
    control, BackendInfo, Call, ClockObservation, DatasetId, Durability, Page, PersistenceBackend,
    Scan,
};
use busbar_contract::records::LaneTokensDelta;
use std::sync::Mutex;

// Atomic in-memory fixture for this owner's predicates, generations and immutable attempts.
// It is deliberately not a production Store or a carrier implementation.
struct AttemptReceipt {
    digest: [u8; 32],
    result: Secret<Vec<u8>>,
}
#[derive(Default)]
struct State {
    rows: BTreeMap<Address, Secret<Vec<u8>>>,
    generations: BTreeMap<[u8; 16], u64>,
    receipts: BTreeMap<[u8; 16], AttemptReceipt>,
    attempts: Vec<[u8; 16]>,
    reads: Vec<usize>,
    last_predicates: Vec<Address>,
    unknown: bool,
    conflict: bool,
    race_meter: bool,
    race_usage_index: bool,
}
#[derive(Default)]
struct Backend(Mutex<State>);
impl Backend {
    fn now(&self) -> ClockObservation {
        ClockObservation {
            authority: [3; 16],
            unix_seconds: 1234,
        }
    }
}
impl PersistenceBackend for Backend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            dataset: DatasetId([1; 16]),
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: busbar_contract::persistence::PHYSICAL_VERSION,
            durability: Durability::Ephemeral,
        }
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            let mut state = self.0.lock().unwrap();
            state.reads.push(request.addresses.len());
            let values = request
                .addresses
                .iter()
                .map(|at| {
                    if at.namespace == control::NAMESPACE.0 {
                        Some(Secret::new(if at.key == control::DATASET_KEY {
                            control::Dataset {
                                id: self.info().dataset,
                                writer_epoch: 1,
                            }
                            .encode()
                            .unwrap()
                            .to_vec()
                        } else {
                            control::Writer {
                                retired_through: 0,
                                admitted_through: 1,
                            }
                            .encode()
                            .unwrap()
                            .to_vec()
                        }))
                    } else if at.namespace == control::GENERATION_NAMESPACE.0 {
                        let ns: [u8; 16] = at.key.as_slice().try_into().unwrap();
                        state
                            .generations
                            .get(&ns)
                            .filter(|g| **g != 0)
                            .map(|g| Secret::new(g.to_le_bytes().to_vec()))
                    } else {
                        state.rows.get(at).cloned()
                    }
                })
                .collect();
            Ok(ReadResult::Values {
                observed_at: self.now(),
                values,
            })
        })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            let state = self.0.lock().unwrap();
            let generation = *state.generations.get(&request.namespace.0).unwrap_or(&0);
            if request.generation.is_some_and(|g| g != generation) {
                return Err(Failure::StaleScan);
            }
            let mut eligible = state.rows.iter().filter(|(at, _)| {
                at.namespace == request.namespace.0
                    && at.key.starts_with(&request.prefix)
                    && request.after.as_ref().is_none_or(|p| &at.key > p)
            });
            let rows: Vec<_> = eligible
                .by_ref()
                .take(request.max_items)
                .map(|(at, v)| (at.clone(), v.clone()))
                .collect();
            let next = eligible
                .next()
                .and_then(|_| rows.last().map(|(at, _)| at.key.clone()));
            Ok(Page {
                generation,
                rows,
                next,
            })
        })
    }
    fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async { Ok(self.now()) })
    }
    fn commit(
        &self,
        prepared: PreparedCandidate,
        _key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let mut state = self.0.lock().unwrap();
            let c = prepared.candidate();
            let digest = prepared.fingerprint();
            state.attempts.push(c.id.operation);
            state.last_predicates = c.predicates.iter().map(|p| p.address.clone()).collect();
            if let Some(found) = state.receipts.get(&c.id.operation) {
                return Ok(if found.digest == digest {
                    Decision::Applied(found.result.clone())
                } else {
                    Decision::OpIdConflict
                });
            }
            if state.conflict {
                state.conflict = false;
                return Ok(Decision::ConditionConflict);
            }
            if state.race_meter {
                state.race_meter = false;
                let d = meter("key", 1);
                let mut row = empty_meter(&d);
                row.checked_add_delta(&d).unwrap();
                state.rows.insert(
                    meter_address(1, &row).unwrap(),
                    Secret::new(encode(&row).unwrap()),
                );
                *state
                    .generations
                    .entry(time_namespace(METERING, 1).0)
                    .or_default() += 1;
                if state
                    .rows
                    .insert(
                        index_address(METERING, 1).unwrap(),
                        Secret::new(index_bytes(1)),
                    )
                    .is_none()
                {
                    *state.generations.entry(METERING.0).or_default() += 1;
                }
            }
            if state.race_usage_index {
                state.race_usage_index = false;
                let mut row = UsageLedger::default();
                row.checked_apply_delta(&delta(1)).unwrap();
                state.rows.insert(
                    usage_address("raced", 2).unwrap(),
                    Secret::new(encode(&row).unwrap()),
                );
                state.rows.insert(
                    index_address(USAGE, 2).unwrap(),
                    Secret::new(index_bytes(2)),
                );
                *state.generations.entry(USAGE.0).or_default() += 1;
                *state
                    .generations
                    .entry(time_namespace(USAGE, 2).0)
                    .or_default() += 1;
            }
            let seal = crate::seal::lend();
            for p in &c.predicates {
                let generation;
                let actual = if p.address.namespace == control::GENERATION_NAMESPACE.0 {
                    let ns: [u8; 16] = p.address.key.as_slice().try_into().unwrap();
                    generation = state
                        .generations
                        .get(&ns)
                        .filter(|g| **g != 0)
                        .map(|g| g.to_le_bytes().to_vec());
                    generation.as_ref()
                } else {
                    state.rows.get(&p.address).map(|v| v.expose(&seal))
                };
                let expected = match &p.expected {
                    ExpectedValue::Absent => None,
                    ExpectedValue::Exact(v) => Some(v.expose(&seal)),
                };
                if actual != expected {
                    return Ok(Decision::ConditionConflict);
                }
            }
            let mut touched = std::collections::BTreeSet::new();
            for m in &c.mutations {
                match m {
                    Mutation::Put { address, value } => {
                        touched.insert(address.namespace);
                        state.rows.insert(address.clone(), value.clone());
                    }
                    Mutation::Delete(at) => {
                        touched.insert(at.namespace);
                        state.rows.remove(at);
                    }
                    _ => panic!("ledger uses point writes"),
                }
            }
            for ns in touched {
                *state.generations.entry(ns).or_default() += 1;
            }
            state.receipts.insert(
                c.id.operation,
                AttemptReceipt {
                    digest,
                    result: c.result.clone(),
                },
            );
            if state.unknown {
                state.unknown = false;
                return Err(Failure::Unknown);
            }
            Ok(Decision::Applied(c.result.clone()))
        })
    }
}
async fn attach(backend: Arc<Backend>) -> CoreStore {
    CoreStore::attach(
        backend,
        WriterAuthority {
            writer_epoch: 1,
            writer: [4; 16],
            execution_epoch: 1,
        },
        Limits {
            pending_operations: 16,
            conflict_retries: 2,
            scan_items: 2,
            scan_bytes: 100_000,
        },
    )
    .await
    .unwrap()
}
fn delta(amount: i128) -> UsageDelta {
    UsageDelta {
        requests: 1,
        billable_requests: 1,
        lanes: vec![LaneTokensDelta {
            scale: 6,
            lane: "model".into(),
            usage_units: BTreeMap::from([("input".into(), amount)]),
        }],
    }
}
fn meter(key: &str, bucket: u64) -> MeteringDelta {
    MeteringDelta {
        pricing: None,
        scale: 6,
        key_id: key.into(),
        bucket,
        lane: "model".into(),
        provider: "provider".into(),
        requests: 1,
        billable_requests: 1,
        key_group_at_use: "group".into(),
        pricing_version: "version".into(),
        priced_from_ms: 123,
        usage_units: BTreeMap::from([("widgets".into(), 1)]),
    }
}
#[tokio::test]
async fn overflow_is_atomic_and_rejected_batch_has_no_receipt() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    store
        .ledger()
        .add_usage("b", 1, &delta(i128::MAX))
        .await
        .unwrap();
    let before = store.ledger().get_usage("b", 1).await.unwrap();
    let cells = [("a", 1, delta(5)), ("b", 1, delta(1))];
    assert!(store
        .ledger()
        .add_usage_batch_deduped(OpId([8; 16]), &cells)
        .await
        .is_err());
    assert_eq!(store.ledger().get_usage("b", 1).await.unwrap(), before);
    assert_eq!(
        store.ledger().get_usage("a", 1).await.unwrap(),
        UsageLedger::default()
    );
    assert_eq!(backend.0.lock().unwrap().receipts.len(), 1);
}
#[tokio::test]
async fn logical_receipt_survives_attachment_and_preserves_original_body() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let op = OpId([8; 16]);
    let cells = [("b", 1, delta(5))];
    backend.0.lock().unwrap().conflict = true;
    store
        .ledger()
        .add_usage_batch_deduped(op, &cells)
        .await
        .unwrap();
    {
        let state = backend.0.lock().unwrap();
        assert_eq!(state.attempts.len(), 2);
        assert_ne!(state.attempts[0], state.attempts[1]);
    }
    let replacement = attach(backend.clone()).await;
    replacement
        .ledger()
        .add_usage_batch_deduped(op, &cells)
        .await
        .unwrap();
    assert_eq!(
        replacement
            .ledger()
            .get_usage("b", 1)
            .await
            .unwrap()
            .requests,
        1
    );
    let mut changed = cells.clone();
    changed[0].2.lanes[0].scale = 0;
    assert!(replacement
        .ledger()
        .add_usage_batch_deduped(op, &changed)
        .await
        .is_err());
    assert_eq!(backend.0.lock().unwrap().attempts.len(), 2);
}
#[tokio::test]
async fn unknown_replays_exact_attempt_before_planning() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    backend.0.lock().unwrap().unknown = true;
    let op = OpId([8; 16]);
    let cells = [("b", 1, delta(5))];
    let err = store
        .ledger()
        .add_usage_batch_deduped(op, &cells)
        .await
        .unwrap_err();
    assert!(err.0.contains("retained operation"));
    assert!(store
        .ledger()
        .add_usage_batch_deduped(op, &[("b", 1, delta(6))])
        .await
        .is_err());
    store
        .ledger()
        .add_usage_batch_deduped(op, &cells)
        .await
        .unwrap();
    assert_eq!(store.ledger().get_usage("b", 1).await.unwrap().requests, 1);
    let state = backend.0.lock().unwrap();
    assert_eq!(state.attempts.len(), 2);
    assert_eq!(state.attempts[0], state.attempts[1]);
}
#[tokio::test]
async fn scans_all_pages_and_prunes_dated_usage_without_receipt_gc() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    for key in ["a", "long-name", "z", "xy", "third"] {
        store.ledger().add_metering(&meter(key, 1)).await.unwrap();
    }
    let rows = store.ledger().list_metering(1).await.unwrap();
    assert_eq!(
        rows.iter().map(|r| r.key_id.as_str()).collect::<Vec<_>>(),
        vec!["a", "long-name", "third", "xy", "z"]
    );
    for window in 0..5 {
        store
            .ledger()
            .add_usage_batch_deduped(OpId::from_parts(9, window), &[("b", window, delta(1))])
            .await
            .unwrap();
    }
    assert_eq!(store.ledger().prune_usage_before(4).await.unwrap(), 3);
    assert_eq!(store.ledger().get_usage("b", 0).await.unwrap().requests, 1);
    assert_eq!(store.ledger().get_usage("b", 4).await.unwrap().requests, 1);
    assert_eq!(store.ledger().prune_metering_before(2).await.unwrap(), 5);
    assert_eq!(store.ledger().prune_metering_before(2).await.unwrap(), 0);
    assert_eq!(store.ledger().prune_usage_before(4).await.unwrap(), 0);
    let receipt_count = backend
        .0
        .lock()
        .unwrap()
        .rows
        .keys()
        .filter(|at| at.key.first() == Some(&b'R'))
        .count();
    assert_eq!(receipt_count, 5);
}
#[test]
fn canonical_records_reject_unknown_versions_nested_fields_and_retain_i128() {
    let mut row = UsageLedger::default();
    row.checked_apply_delta(&delta(i128::MAX)).unwrap();
    let bytes = encode(&row).unwrap();
    assert_eq!(
        decode::<UsageLedger>(&Secret::new(bytes.clone())).unwrap(),
        row
    );
    let text = String::from_utf8(bytes).unwrap();
    let reordered = text.replacen("{\"version\":1,\"record\":", "{ \"record\" : ", 1);
    let reordered = format!("{}, \"version\":1 }}", &reordered[..reordered.len() - 1]);
    assert_eq!(
        decode::<UsageLedger>(&Secret::new(reordered.into_bytes())).unwrap(),
        row
    );
    assert!(decode::<UsageLedger>(&Secret::new(
        text.replace("\"version\":1", "\"version\":2").into_bytes()
    ))
    .is_err());
    assert!(decode::<UsageLedger>(&Secret::new(
        text.replace("\"requests\":1", "\"unknown\":1,\"requests\":1")
            .into_bytes()
    ))
    .is_err());
}

#[tokio::test]
async fn selected_roles_share_legacy_scan_prefix_without_merging_and_replay_once() {
    use busbar_contract::records::MeteringPricingV1 as Pricing;
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let legacy = meter("key", 1);
    let mut usage = legacy.clone();
    usage.pricing = Some(Pricing::SelectedUsage);
    usage.requests = 0;
    usage.billable_requests = 0;
    let mut request = legacy.clone();
    request.pricing = Some(Pricing::SelectedRequest);
    request.usage_units.clear();
    let mut fee = request.clone();
    fee.requests = 0;
    fee.billable_requests = 0;
    fee.pricing = Some(Pricing::SelectedFee {
        lane: Some("original\u{1f}pool".into()),
        charged: 0,
        refunded: 0,
        unknown: 1,
    });
    let deltas = [legacy.clone(), usage, request, fee];
    let operation = OpId([0x78; 16]);
    store
        .ledger()
        .add_metering_batch_deduped(operation, &deltas)
        .await
        .unwrap();
    store
        .ledger()
        .add_metering_batch_deduped(operation, &deltas)
        .await
        .unwrap();
    let rows = store.ledger().list_metering(1).await.unwrap();
    let scoped = store
        .ledger()
        .metering(&mut Tx::new(&store), 1, Some("key"))
        .await
        .unwrap();
    assert_eq!(rows, scoped);
    assert_eq!(rows.len(), 4);
    assert_eq!(rows.iter().map(|row| row.requests).sum::<u64>(), 2);
    let legacy_address = meter_address(1, &empty_meter(&legacy)).unwrap();
    {
        let state = backend.0.lock().unwrap();
        let stored: Vec<_> = state
            .rows
            .iter()
            .filter(|(at, _)| at.key.starts_with(&legacy_address.key))
            .collect();
        assert_eq!(stored.len(), 4);
        for (at, value) in stored {
            let components = keys::components(&at.key, b'M').unwrap();
            let row: MeteringRow = decode(value).unwrap();
            assert_eq!(components.len(), if row.pricing.is_some() { 12 } else { 8 });
            let wire: Record<MeteringRow> =
                busbar_contract::json::parse(value.expose(&crate::seal::lend())).unwrap();
            assert_eq!(wire.version, if row.pricing.is_some() { 2 } else { 1 });
            if row.pricing.is_some() {
                // The pinned predecessor's envelope/version check must refuse matching selected rows.
                assert_ne!(wire.version, 1);
            }
        }
    }
    assert_eq!(store.ledger().prune_metering_before(2).await.unwrap(), 4);
    assert!(store.ledger().list_metering(1).await.unwrap().is_empty());
}

/// The stored row carries every count by class: a row holding a count member outside the canonical
/// shape (an earlier release's fixed column, under any name) is refused whole by the shape check,
/// never read with that count dropped.
#[test]
fn a_metering_row_with_a_fixed_count_member_is_refused_never_read_short() {
    let d = meter("key", 1);
    let mut row = empty_meter(&d);
    row.checked_add_delta(&d).unwrap();
    let text = String::from_utf8(encode(&row).unwrap()).unwrap();
    let read: MeteringRow = decode(&Secret::new(text.clone().into_bytes())).unwrap();
    assert_eq!(read.usage_units["widgets"], 1);
    let earlier = text.replacen("\"requests\":", "\"old_widget_count\":5,\"requests\":", 1);
    assert_ne!(earlier, text);
    assert!(decode::<MeteringRow>(&Secret::new(earlier.into_bytes())).is_err());
}

#[tokio::test]
async fn selected_meter_address_refuses_malformed_suffix_and_envelope_downgrade() {
    use busbar_contract::records::MeteringPricingV1 as Pricing;
    let mut delta = meter("key", 1);
    delta.requests = 0;
    delta.billable_requests = 0;
    delta.pricing = Some(Pricing::SelectedUsage);
    let mut row = empty_meter(&delta);
    row.checked_add_delta(&delta).unwrap();
    let address = meter_address(1, &row).unwrap();
    let mut bad = address.clone();
    bad.key.push(0);
    // The live partition scan takes the canonical selected cell and refuses one whose suffix
    // is malformed, rather than reading or pruning it as a metering row.
    for (at, canonical) in [(address, true), (bad, false)] {
        let backend = Arc::new(Backend::default());
        let store = attach(backend.clone()).await;
        {
            let mut state = backend.0.lock().unwrap();
            state.rows.insert(
                index_address(METERING, 1).unwrap(),
                Secret::new(index_bytes(1)),
            );
            state.rows.insert(at, Secret::new(encode(&row).unwrap()));
        }
        let pruned = store.ledger().prune_metering_before(2).await;
        assert_eq!(pruned.ok(), canonical.then_some(1));
    }
    let text = String::from_utf8(encode(&row).unwrap()).unwrap();
    let changed = text.replacen("\"version\":2", "\"version\":1", 1);
    assert!(decode::<MeteringRow>(&Secret::new(changed.into_bytes())).is_err());
}

/// The migrator writes ledger rows only through these encoders, so every row they build must
/// land where the live owner reads it: the cell reads, the metering list and the partition
/// prune that discovers dated cells through the index.
#[tokio::test]
async fn migration_encoder_rows_land_at_live_read_addresses() {
    use busbar_contract::records::{LaneTokens, MeteringPricingV1 as Pricing};
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let usage = UsageLedger {
        requests: 7,
        billable_requests: 5,
        lanes: vec![LaneTokens {
            scale: 6,
            lane: "model".into(),
            usage_units: BTreeMap::from([("input".into(), 9)]),
        }],
    };
    let legacy_delta = meter("key", 3);
    let mut legacy = empty_meter(&legacy_delta);
    legacy.checked_add_delta(&legacy_delta).unwrap();
    let mut selected_delta = meter("key", 3);
    selected_delta.requests = 0;
    selected_delta.billable_requests = 0;
    selected_delta.pricing = Some(Pricing::SelectedUsage);
    let mut selected = empty_meter(&selected_delta);
    selected.checked_add_delta(&selected_delta).unwrap();
    let mut rows = migration_usage("bucket", 3, &usage).unwrap();
    rows.extend(migration_metering(3, &legacy).unwrap());
    rows.extend(migration_metering(3, &selected).unwrap());
    {
        let mut state = backend.0.lock().unwrap();
        let seal = crate::seal::lend();
        for (at, value) in rows {
            // Only a shared partition index may repeat, byte for byte, as the migrator requires.
            if let Some(previous) = state.rows.insert(at.clone(), value.clone()) {
                assert_eq!(at.key.first(), Some(&b'P'));
                assert_eq!(previous.expose(&seal), value.expose(&seal));
            }
        }
    }
    assert_eq!(store.ledger().get_usage("bucket", 3).await.unwrap(), usage);
    let metering = store.ledger().list_metering(3).await.unwrap();
    assert_eq!(metering.len(), 2);
    assert!(metering.contains(&legacy));
    assert!(metering.contains(&selected));
    // The prune finds each partition only through its index and refuses any cell whose address
    // is not the one its owner would build, so a full prune proves both landed canonically.
    assert_eq!(store.ledger().prune_usage_before(4).await.unwrap(), 1);
    assert_eq!(store.ledger().prune_metering_before(4).await.unwrap(), 2);
    assert_eq!(
        store.ledger().get_usage("bucket", 3).await.unwrap(),
        UsageLedger::default()
    );
    assert!(store.ledger().list_metering(3).await.unwrap().is_empty());
}

#[tokio::test]
async fn correction_guards_complete_selection_and_usage_prestate() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let key = busbar_contract::records::VirtualKey {
        id: "key".into(),
        enabled: true,
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    backend.0.lock().unwrap().attempts.clear();
    let mut replacement = UsageLedger::default();
    replacement.checked_apply_delta(&delta(50)).unwrap();
    let request = correction::Request {
        version: 1,
        op_id: OpId([7; 16]),
        key_id: "key".into(),
        day_start: 1,
        metering: vec![],
        usage: vec![correction::UsageChange {
            address: correction::UsageAddress {
                bucket_id: "b".into(),
                window_start: 1,
            },
            expected: UsageLedger::default(),
            replacement,
        }],
    };
    backend.0.lock().unwrap().race_meter = true;
    backend.0.lock().unwrap().reads.clear();
    assert_eq!(
        store
            .ledger()
            .apply_usage_correction(&request)
            .await
            .unwrap(),
        correction::Decision::ConditionConflict
    );
    assert_eq!(backend.0.lock().unwrap().reads, vec![4, 4]);
    assert_eq!(
        store.ledger().get_usage("b", 1).await.unwrap(),
        UsageLedger::default()
    );
    assert_eq!(backend.0.lock().unwrap().attempts.len(), 1);
    let mut current = request.clone();
    current.metering = store.ledger().list_metering(1).await.unwrap();
    current.op_id = OpId([6; 16]);
    assert_eq!(
        store
            .ledger()
            .apply_usage_correction(&current)
            .await
            .unwrap(),
        correction::Decision::Applied
    );
    assert_eq!(
        store
            .ledger()
            .apply_usage_correction(&current)
            .await
            .unwrap(),
        correction::Decision::Applied
    );
    assert_eq!(store.ledger().get_usage("b", 1).await.unwrap().requests, 1);
    let mut mismatch = current.clone();
    mismatch.op_id = OpId([5; 16]);
    assert_eq!(
        store
            .ledger()
            .apply_usage_correction(&mismatch)
            .await
            .unwrap(),
        correction::Decision::ConditionConflict
    );
}
#[tokio::test]
async fn sequential_refund_floor_and_metering_overflow_remain_atomic() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let mut refund = delta(-5);
    refund.requests = -5;
    refund.billable_requests = -5;
    store
        .ledger()
        .add_usage_batch_deduped(OpId([7; 16]), &[("b", 1, refund), ("b", 1, delta(3))])
        .await
        .unwrap();
    let row = store.ledger().get_usage("b", 1).await.unwrap();
    assert_eq!(row.requests, 1);
    assert_eq!(row.lanes[0].usage_units["input"], 3);
    let mut max = meter("max", 1);
    max.usage_units.insert("widgets".into(), i128::MAX);
    store.ledger().add_metering(&max).await.unwrap();
    let mut one = max.clone();
    one.usage_units.insert("widgets".into(), 1);
    assert!(store
        .ledger()
        .add_metering_batch_deduped(OpId([6; 16]), &[meter("new", 1), one])
        .await
        .is_err());
    let rows = store.ledger().list_metering(1).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].usage_units["widgets"], i128::MAX);
}

#[tokio::test]
async fn batches_prefetch_distinct_rows_once_and_keep_sequential_floor_order() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    let names: Vec<_> = (0..40).map(|n| format!("key-{n}")).collect();
    let mut cells = Vec::new();
    for name in &names {
        let mut refund = delta(-10);
        refund.requests = -4;
        refund.billable_requests = -4;
        cells.extend([
            (name.as_str(), 1, delta(7)),
            (name.as_str(), 1, refund),
            (name.as_str(), 1, delta(3)),
        ]);
    }
    backend.0.lock().unwrap().reads.clear();
    store
        .ledger()
        .add_usage_batch_deduped(OpId([11; 16]), &cells)
        .await
        .unwrap();
    assert_eq!(backend.0.lock().unwrap().reads, vec![42]);
    for name in &names {
        let row = store.ledger().get_usage(name, 1).await.unwrap();
        assert_eq!(row.requests, 1);
        assert_eq!(row.billable_requests, 1);
        assert_eq!(row.lanes[0].usage_units["input"], 3);
    }
    let deltas: Vec<_> = names
        .iter()
        .flat_map(|name| [meter(name, 1), meter(name, 1)])
        .collect();
    backend.0.lock().unwrap().reads.clear();
    store
        .ledger()
        .add_metering_batch_deduped(OpId([12; 16]), &deltas)
        .await
        .unwrap();
    assert_eq!(backend.0.lock().unwrap().reads, vec![42]);
    let rows = store.ledger().list_metering(1).await.unwrap();
    assert_eq!(rows.len(), 40);
    assert!(rows
        .iter()
        .all(|row| row.usage_units["widgets"] == 2 && row.requests == 2));
    // A warm transaction must not issue additional reads for cached/changed rows.
    let mut tx = Tx::new(&store);
    let at = usage_address(&names[0], 1).unwrap();
    backend.0.lock().unwrap().reads.clear();
    tx.prefetch(vec![at.clone(), at.clone()]).await.unwrap();
    tx.put(at.clone(), &UsageLedger::default()).unwrap();
    tx.prefetch(vec![at]).await.unwrap();
    assert_eq!(backend.0.lock().unwrap().reads, vec![1]);
}

#[tokio::test]
async fn partitions_isolate_bucket_writes_and_keep_index_metadata_stable() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    store.ledger().add_usage("b", 1, &delta(1)).await.unwrap();
    store.ledger().add_usage("b", 2, &delta(1)).await.unwrap();
    assert_ne!(
        usage_address("b", 1).unwrap().namespace,
        usage_address("b", 2).unwrap().namespace
    );
    assert_ne!(usage_address("b", 1).unwrap().namespace, USAGE.0);
    let original_index_generation = backend.0.lock().unwrap().generations[&USAGE.0];
    store.ledger().add_usage("b", 1, &delta(1)).await.unwrap();
    {
        let state = backend.0.lock().unwrap();
        assert_eq!(state.generations[&USAGE.0], original_index_generation);
        assert!(state
            .last_predicates
            .iter()
            .all(|at| at.namespace != USAGE.0));
        for time in [1, 2] {
            let at = index_address(USAGE, time).unwrap();
            assert_eq!(index_time(&at, &state.rows[&at], USAGE).unwrap(), time);
        }
    }
    for name in ["a", "b", "c", "d"] {
        store.ledger().add_metering(&meter(name, 1)).await.unwrap();
    }
    let namespace = time_namespace(METERING, 1);
    let prefix = keys::framed(b'M', &[&METERING.0, &1u64.to_be_bytes()]).unwrap();
    let first = backend
        .scan(Arc::new(Scan {
            dataset: store.info().dataset,
            namespace,
            prefix: prefix.clone(),
            after: None,
            generation: None,
            allow_change: false,
            max_items: 2,
            max_bytes: 100_000,
        }))
        .await
        .unwrap();
    assert!(first.next.is_some());
    // Creating another bucket changes the family index, but not this day scan.
    store
        .ledger()
        .add_metering(&meter("elsewhere", 2))
        .await
        .unwrap();
    let second = backend
        .scan(Arc::new(Scan {
            dataset: store.info().dataset,
            namespace,
            prefix,
            after: first.next,
            generation: Some(first.generation),
            allow_change: false,
            max_items: 2,
            max_bytes: 100_000,
        }))
        .await
        .unwrap();
    assert_eq!(second.rows.len(), 2);
    assert_eq!(second.generation, first.generation);
    let a = OpId::from_parts(77, 1);
    let b = OpId::from_parts(77, 2);
    let c = OpId::from_parts(78, 1);
    assert_eq!(
        receipt_address(a).unwrap().namespace,
        receipt_address(b).unwrap().namespace
    );
    assert_ne!(
        receipt_address(a).unwrap().key,
        receipt_address(b).unwrap().key
    );
    assert_ne!(
        receipt_address(a).unwrap().namespace,
        receipt_address(c).unwrap().namespace
    );
    assert_eq!(store.ledger().prune_usage_before(3).await.unwrap(), 2);
    let state = backend.0.lock().unwrap();
    assert!(state.rows.contains_key(&index_address(USAGE, 1).unwrap()));
    assert!(state.rows.contains_key(&index_address(USAGE, 2).unwrap()));
}

#[tokio::test]
async fn prune_replans_when_a_partition_is_created_after_index_scan() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    store
        .ledger()
        .add_usage("original", 1, &delta(1))
        .await
        .unwrap();
    backend.0.lock().unwrap().race_usage_index = true;
    assert_eq!(store.ledger().prune_usage_before(3).await.unwrap(), 2);
    assert_eq!(
        store.ledger().get_usage("original", 1).await.unwrap(),
        UsageLedger::default()
    );
    assert_eq!(
        store.ledger().get_usage("raced", 2).await.unwrap(),
        UsageLedger::default()
    );
    let state = backend.0.lock().unwrap();
    assert_eq!(state.attempts.len(), 3); // initial write, refused stale plan, atomic replacement plan
    assert!(state.rows.contains_key(&index_address(USAGE, 1).unwrap()));
    assert!(state.rows.contains_key(&index_address(USAGE, 2).unwrap()));
}

/// Production sources across the workspace: every `.rs` under `crates/*/src`, without test files
/// (`tests` directories, `tests.rs`, `*_tests.rs`), each line stripped of `//` comments.
fn production_sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, rel: &str, out: &mut Vec<(String, String)>) {
        let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let rel = format!("{rel}/{name}");
            if path.is_dir() {
                if name != "tests" && name != "benches" {
                    walk(&path, &rel, out);
                }
            } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let code = text
                    .lines()
                    .map(|line| line.split("//").next().unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join("\n");
                out.push((rel, code));
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut names: Vec<String> = std::fs::read_dir(&crates)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let src = crates.join(&name).join("src");
        if src.is_dir() {
            walk(&src, &format!("{name}/src"), &mut out);
        }
    }
    out
}

/// The places `needle` is called (not defined) in production sources, by file.
fn production_calls(sources: &[(String, String)], needle: &str) -> Vec<String> {
    let mut calls = Vec::new();
    for (path, code) in sources {
        for (at, _) in code.match_indices(needle) {
            if !code[..at].trim_end().ends_with("fn") {
                calls.push(path.clone());
            }
        }
    }
    calls
}

const LEDGER: &str = "busbar-kernel/src/off_path/governance/persistence/ledger.rs";

/// RESOLVE-EVIDENCE (i): every delete of a usage or metering ledger row, pinned. The not-landed
/// rule (raw_recovery.rs `raw_ledger_evidence`) takes an empty cell as proof that an operation
/// never applied, which holds only while nothing deletes a row it reads:
///
/// - the ledger's own writes delete a cell only in the horizon prune (`prune_attempt`): one
///   `changes.insert(at, None)` in ledger.rs, and no `DeleteRange`;
/// - the dated-usage horizon prune is wired once, `purge_usage_windows`, at `now - horizon`
///   (never a window the rule accepts: the test above);
/// - the metering prune is NOT wired: design MONEY-REMOVAL-TOMBSTONE keeps it unwired until the
///   Store keeps a tombstone for a removed operation, because the rule treats every metering cell
///   as proof. Wiring `prune_metering_before` fails here: the rule must first exclude pruned
///   metering buckets;
/// - corrections, window rolls and unit removal write cells (corrections and rolls) or delete only
///   receipts and recovery heads (removal, `terminal_receipts`): none deletes a cell;
/// - outside the ledger, only `unit_checkpoint.rs` (reads a cell namespace's pending state) and
///   `persistence/observations.rs` (its own rows in the unpartitioned usage family, Put only) name
///   the ledger's namespaces.
#[test]
fn nothing_deletes_a_ledger_row_the_not_landed_rule_reads() {
    let sources = production_sources();
    let ledger = &sources
        .iter()
        .find(|(path, _)| path == LEDGER)
        .expect("the ledger source")
        .1;
    assert_eq!(
        ledger.matches(".insert(at, None)").count(),
        1,
        "the horizon prune is the ledger's one cell delete"
    );
    let prune = ledger
        .find("async fn prune_attempt(")
        .expect("the prune attempt");
    assert!(ledger[prune..].contains(".insert(at, None)"));
    assert!(!ledger[..prune].contains(".insert(at, None)"));
    assert_eq!(ledger.matches("Mutation::Delete").count(), 1);
    assert!(!ledger.contains("DeleteRange"));

    assert_eq!(
        production_calls(&sources, "prune_metering_before("),
        Vec::<String>::new(),
        "MONEY-REMOVAL-TOMBSTONE: the metering prune stays unwired until the Store keeps a \
         tombstone; the not-landed rule takes every empty metering cell as proof"
    );
    let usage_prunes = production_calls(&sources, "prune_usage_before(");
    assert_eq!(usage_prunes, ["busbar-kernel/src/governance/mod.rs"]);
    let caller = &sources
        .iter()
        .find(|(path, _)| path == "busbar-kernel/src/governance/mod.rs")
        .unwrap()
        .1;
    assert!(caller.contains("let before = now.saturating_sub(USAGE_WINDOW_HORIZON_SECS);"));
    assert!(caller.contains("prune_usage_before(before)"));

    let mut named = Vec::new();
    for (path, code) in &sources {
        if path != LEDGER
            && (code.contains("ledger::USAGE")
                || code.contains("ledger::METERING")
                || code.contains("busbar.usage.v1")
                || code.contains("busbar.meter.v1"))
        {
            named.push(path.as_str());
        }
    }
    assert_eq!(
        named,
        ["busbar-kernel/src/persistence/observations.rs",],
        "a new reader or writer of the ledger's namespaces must be judged against the rule"
    );
    let observations = &sources
        .iter()
        .find(|(path, _)| path == "busbar-kernel/src/persistence/observations.rs")
        .unwrap()
        .1;
    assert!(
        !observations.contains("Mutation::Delete") && !observations.contains("DeleteRange"),
        "observations only put rows in the usage family"
    );
}

/// Every metering field reads back exactly through the live Store, for each selected pricing role,
/// and the UTC-day bucket is the Store key the row is filed under: the same row in the next bucket
/// lists only there, and an untouched bucket lists nothing.
#[tokio::test]
async fn every_metering_field_reads_back_and_the_bucket_is_its_store_key() {
    use busbar_contract::records::MeteringPricingV1 as Pricing;
    let store = attach(Arc::new(Backend::default())).await;
    let bucket = 20_000 * 86_400;
    let next = bucket + 86_400;
    let base = |key: &str, lane: &str, provider: &str, group: &str, version: &str, priced: u64| {
        MeteringDelta {
            pricing: None,
            scale: 6,
            key_id: key.into(),
            bucket,
            lane: lane.into(),
            provider: provider.into(),
            requests: 0,
            billable_requests: 0,
            key_group_at_use: group.into(),
            pricing_version: version.into(),
            priced_from_ms: priced,
            usage_units: BTreeMap::new(),
        }
    };
    let request = MeteringDelta {
        pricing: Some(Pricing::SelectedRequest),
        requests: 7,
        billable_requests: 5,
        ..base("vk_req", "lane-r", "prov-r", "group-r", "price-r", 1_001)
    };
    let usage = MeteringDelta {
        pricing: Some(Pricing::SelectedUsage),
        usage_units: BTreeMap::from([("input".into(), 11_000_000), ("output".into(), 13_500_000)]),
        ..base("vk_use", "lane-u", "prov-u", "group-u", "price-u", 1_002)
    };
    let fee = MeteringDelta {
        pricing: Some(Pricing::SelectedFee {
            lane: Some("fee-lane".into()),
            charged: 17,
            refunded: 19,
            unknown: 23,
        }),
        ..base("vk_fee", "lane-f", "prov-f", "group-f", "price-f", 1_003)
    };
    let elsewhere = MeteringDelta {
        bucket: next,
        ..request.clone()
    };
    for delta in [&request, &usage, &fee, &elsewhere] {
        store.ledger().add_metering(delta).await.unwrap();
    }
    let row = |d: &MeteringDelta| MeteringRow {
        pricing: d.pricing.clone(),
        scale: 6,
        key_id: d.key_id.clone(),
        lane: d.lane.clone(),
        provider: d.provider.clone(),
        requests: d.requests,
        billable_requests: d.billable_requests,
        key_group_at_use: d.key_group_at_use.clone(),
        pricing_version: d.pricing_version.clone(),
        priced_from_ms: d.priced_from_ms,
        usage_units: d.usage_units.clone(),
    };

    let mut rows = store.ledger().list_metering(bucket).await.unwrap();
    rows.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    assert_eq!(rows, vec![row(&fee), row(&request), row(&usage)]);
    assert_eq!(
        store.ledger().list_metering(next).await.unwrap(),
        vec![row(&elsewhere)]
    );
    assert!(store
        .ledger()
        .list_metering(bucket - 86_400)
        .await
        .unwrap()
        .is_empty());
}
