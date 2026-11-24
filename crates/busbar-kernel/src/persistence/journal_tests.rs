// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[path = "journal/conditional_tests.rs"]
mod conditional_tests;
#[path = "journal/money_flag_tests.rs"]
mod money_flag_tests;
use crate::persistence::{commit::SubmitResult, facade::Limits};
use busbar_contract::persistence::{
    control, BackendInfo, Call, ClockObservation, Decision, Durability, Page, PersistenceBackend,
    Scan,
};
use busbar_kernel_wal::{journal::body_digest, RecordClass};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

#[derive(Default)]
struct State {
    rows: BTreeMap<Address, Secret<Vec<u8>>>,
    receipts: HashMap<[u8; 16], [u8; 32]>,
    sent: Vec<PreparedCandidate>,
}
fn control_address(key: Vec<u8>) -> Address {
    Address {
        namespace: control::NAMESPACE.0,
        key,
    }
}
fn row(state: &State, address: &Address) -> Option<Secret<Vec<u8>>> {
    if let Some(value) = state.rows.get(address) {
        return Some(value.clone());
    }
    if address.namespace != control::NAMESPACE.0 {
        return None;
    }
    let value = if address.key == control::DATASET_KEY {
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
    Some(Secret::new(value))
}
fn set_root_epoch(backend: &Backend, epoch: u64) {
    backend.state.lock().unwrap().rows.insert(
        control_address(control::DATASET_KEY.to_vec()),
        Secret::new(
            control::Dataset {
                id: DatasetId([1; 16]),
                writer_epoch: epoch,
            }
            .encode()
            .unwrap()
            .to_vec(),
        ),
    );
}
type ReadProbe = Arc<dyn Fn(&Read) + Send + Sync>;
#[derive(Default)]
struct Backend {
    state: Mutex<State>,
    lose_reply: AtomicBool,
    expire_receipt: AtomicBool,
    hang: AtomicBool,
    /// Called with every read request before it is answered.
    on_read: Mutex<Option<ReadProbe>>,
    /// Hang every commit from this send count on (0: never).
    hang_from: std::sync::atomic::AtomicUsize,
    /// Hold the first commit until `release_first` is notified.
    hold_first: AtomicBool,
    release_first: tokio::sync::Notify,
    /// Report `Durability::Ephemeral` (SEALING-FIX §3.9: only such a journal is ever cut).
    ephemeral: AtomicBool,
    hold_cut: AtomicBool,
    cut_entered: tokio::sync::Notify,
    release_cut: tokio::sync::Notify,
    /// Refuse any read whose answer would exceed this many bytes, as a store's per-read byte
    /// limit does (0: no limit).
    read_byte_limit: std::sync::atomic::AtomicUsize,
    /// M16: the request bound this store declares (`max_commit_bytes`; 0: none). A commit whose encoding does not
    /// fit is refused `Overloaded` before it is sent, exactly as the plugin store adapter refuses it.
    commit_byte_limit: std::sync::atomic::AtomicUsize,
    /// How many commits `commit_byte_limit` refused.
    overloaded: std::sync::atomic::AtomicUsize,
    /// AF2 F1: the request size this store INSTANCE accepts when below what it declares (an input
    /// budget under its `max_out`; 0: as declared). A larger commit is SENT and answered a capacity
    /// refusal before anything applies, which the plugin store adapter maps to `Failure::Refused`.
    accepted_byte_limit: std::sync::atomic::AtomicUsize,
    /// How many commits `accepted_byte_limit` refused.
    capacity_refused: std::sync::atomic::AtomicUsize,
    /// How many times core asked this store for its declared bound (`max_commit_bytes`).
    bound_reads: std::sync::atomic::AtomicUsize,
}
impl PersistenceBackend for Backend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            dataset: DatasetId([1; 16]),
            atomic_domain: [2; 16],
            clock_authority: [3; 16],
            physical_version: busbar_contract::persistence::PHYSICAL_VERSION,
            durability: if self.ephemeral.load(Ordering::SeqCst) {
                Durability::Ephemeral
            } else {
                Durability::Local
            },
        }
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        let probe = self.on_read.lock().unwrap().clone();
        if let Some(probe) = probe {
            probe(&request);
        }
        Box::pin(async move {
            let state = self.state.lock().unwrap();
            let values: Vec<_> = request
                .addresses
                .iter()
                .map(|address| row(&state, address))
                .collect();
            let limit = self.read_byte_limit.load(Ordering::SeqCst);
            let bytes: usize = values
                .iter()
                .flatten()
                .map(|value| value.expose(&crate::seal::lend()).len())
                .sum();
            if limit != 0 && bytes > limit {
                return Err(Failure::Refused);
            }
            Ok(ReadResult::Values {
                observed_at: ClockObservation {
                    authority: [3; 16],
                    unix_seconds: 10,
                },
                values,
            })
        })
    }
    /// Open reads the retained audit head samples back by scan (audit-chain-digest-v4 §6), so
    /// that schema is answered like a store; any other scan is the journal's, and replay must
    /// never scan it.
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        assert!(
            request
                .prefix
                .starts_with(super::audit_heads::SCHEMA.as_bytes()),
            "replay must walk the selected immutable prefix"
        );
        Box::pin(async move {
            let state = self.state.lock().unwrap();
            let seal = crate::seal::lend();
            let mut bytes = 0;
            let mut rows = Vec::new();
            let mut more = false;
            for (address, value) in &state.rows {
                if address.namespace != request.namespace.0
                    || !address.key.starts_with(&request.prefix)
                    || request
                        .after
                        .as_ref()
                        .is_some_and(|key| key >= &address.key)
                {
                    continue;
                }
                bytes += address.key.len() + value.expose(&seal).len();
                if rows.len() == request.max_items || bytes > request.max_bytes {
                    more = true;
                    break;
                }
                rows.push((address.clone(), value.clone()));
            }
            Ok(Page {
                generation: 0,
                next: if more {
                    rows.last().map(|(address, _)| address.key.clone())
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
    fn max_commit_bytes(&self) -> Option<usize> {
        self.bound_reads.fetch_add(1, Ordering::SeqCst);
        match self.commit_byte_limit.load(Ordering::SeqCst) {
            0 => None,
            limit => Some(limit),
        }
    }
    fn commit(
        &self,
        prepared: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        let limit = self.commit_byte_limit.load(Ordering::SeqCst);
        if limit != 0 {
            let mut out =
                busbar_plugin_abi::host_side::out_bufs::BufQueues::global().acquire(limit);
            if busbar_ports::codec::store::encode_candidate(
                &mut out,
                &prepared,
                &key,
                &busbar_contract::plugin::TestKernelSeal,
            )
            .is_err()
            {
                self.overloaded.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async { Err(Failure::Overloaded) });
            }
        }
        let accepted = self.accepted_byte_limit.load(Ordering::SeqCst);
        if accepted != 0 {
            let mut out =
                busbar_plugin_abi::host_side::out_bufs::BufQueues::global().acquire(accepted);
            if busbar_ports::codec::store::encode_candidate(
                &mut out,
                &prepared,
                &key,
                &busbar_contract::plugin::TestKernelSeal,
            )
            .is_err()
            {
                self.capacity_refused.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async { Err(Failure::Refused) });
            }
        }
        let sent = {
            let mut state = self.state.lock().unwrap();
            state.sent.push(prepared.clone());
            state.sent.len()
        };
        Box::pin(async move {
            if self.hold_cut.load(Ordering::SeqCst) && prepared.candidate().mutations.iter().any(|m| {
                matches!(m, Mutation::Put { address, .. } if address.key.get(24) == Some(&b'B'))
            }) {
                self.cut_entered.notify_one();
                self.release_cut.notified().await;
            }
            let hang_from = self.hang_from.load(Ordering::SeqCst);
            if self.hang.load(Ordering::SeqCst) || (hang_from != 0 && sent >= hang_from) {
                std::future::pending::<()>().await;
            }
            if sent == 1 && self.hold_first.load(Ordering::SeqCst) {
                self.release_first.notified().await;
            }
            let mut state = self.state.lock().unwrap();
            let candidate = prepared.candidate();
            if self.expire_receipt.swap(false, Ordering::SeqCst) {
                return Ok(Decision::Fenced);
            }
            if let Some(digest) = state.receipts.get(&candidate.id.operation) {
                return Ok(if *digest == prepared.fingerprint() {
                    Decision::Applied(candidate.result.clone())
                } else {
                    Decision::OpIdConflict
                });
            }
            for predicate in &candidate.predicates {
                let found = row(&state, &predicate.address);
                if !match &predicate.expected {
                    ExpectedValue::Absent => found.is_none(),
                    ExpectedValue::Exact(value) => found.as_ref() == Some(value),
                } {
                    return Ok(Decision::ConditionConflict);
                }
            }
            for mutation in &candidate.mutations {
                match mutation {
                    Mutation::Put { address, value } => {
                        state.rows.insert(address.clone(), value.clone());
                    }
                    Mutation::Delete(address) => {
                        state.rows.remove(address);
                    }
                    Mutation::DeleteRange { .. } => panic!("journal never uses range deletion"),
                }
            }
            state
                .receipts
                .insert(candidate.id.operation, prepared.fingerprint());
            if self.lose_reply.swap(false, Ordering::SeqCst) {
                return Err(Failure::Unknown);
            }
            Ok(Decision::Applied(candidate.result.clone()))
        })
    }
}
async fn attach(backend: Arc<Backend>, writer: u8) -> CoreStore {
    attach_at(backend, writer, 2).await
}
async fn attach_at(backend: Arc<Backend>, writer: u8, writer_epoch: u64) -> CoreStore {
    CoreStore::attach(
        backend,
        WriterAuthority {
            writer_epoch,
            writer: [writer; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 8,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 128 * 1024,
        },
    )
    .await
    .unwrap()
}
fn record(seq: u64, previous: [u8; 32], body: Vec<u8>) -> Record {
    let mut record = JournalRecord {
        class: RecordClass::Transaction,
        node: 7,
        node_seq: seq,
        lease_epoch: 9,
        policy_epoch: 11,
        wall: 13,
        mono: 17,
        body_hash: body_digest(&body),
        body,
        prev_hash: previous,
        hash: [0; 32],
    };
    record.hash = record.digest_of_chain();
    Record::new(7, seq, record.encode())
}
fn hash(record: &Record) -> [u8; 32] {
    JournalRecord::decode(&record.body).unwrap().hash
}

/// A `journal-quarantine` ChainBreak body, in the field order the old engine wrote, naming the
/// hole between `before` and `after`.
fn quarantine_body(before: u64, after: u64) -> Vec<u8> {
    let mut body = busbar_kernel_wal::BodyWriter::new();
    body.text(busbar_kernel_wal::QUARANTINE_BODY_TAG)
        .text("")
        .num(0)
        .num(0)
        .num(0)
        .num(1)
        .text("in-process")
        .num(0)
        .num(1)
        .num(1)
        .num(7)
        .num(before)
        .num(1)
        .num(7)
        .num(after);
    body.finish()
}

fn chain_break(seq: u64, previous: [u8; 32], before: u64, after: u64) -> Record {
    let mut frame =
        JournalRecord::decode(&record(seq, previous, quarantine_body(before, after)).body).unwrap();
    frame.class = RecordClass::ChainBreak;
    frame.hash = frame.digest_of_chain();
    Record::new(7, seq, frame.encode())
}

#[test]
fn records_seal_keeps_its_sha256_recipe() {
    // The seal moved to ring's SHA-256 for speed; the recipe and its bytes are unchanged.
    fn portable(previous: [u8; 32], bytes: &[u8]) -> [u8; 32] {
        let mut hash = crate::hashing::Sha256::new();
        hash.update(b"busbar.journal.original-proof/1\0");
        hash.update(previous);
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
        hash.finalize()
    }
    let mut seal = [0u8; 32];
    for len in [0usize, 1, 23, 55, 56, 63, 64, 65, 300, 4096, 70_000] {
        let body: Vec<u8> = (0..len).map(|i| (i * 31 + len) as u8).collect();
        let next = extend_records_seal(seal, &body);
        assert_eq!(next, portable(seal, &body), "seal differs at {len} bytes");
        seal = next;
    }
}

#[test]
fn historical_snapshot_preserves_original_prefix_and_quarantine_bridge() {
    use historical::{HistoricalSnapshot, SnapshotBudget};
    let first = record(8, [19; 32], vec![1]);
    let omitted = record(9, hash(&first), vec![2]);
    let after = record(10, hash(&omitted), vec![3]);
    let note = chain_break(11, hash(&after), 8, 10);
    let records = vec![first, after, note];
    let snapshot = HistoricalSnapshot::verify(
        7,
        records.clone(),
        SnapshotBudget {
            records: 3,
            bytes: 4096,
        },
    )
    .unwrap();
    assert_eq!(snapshot.node(), 7);
    assert_eq!(snapshot.first_previous(), [19; 32]);
    assert_eq!(snapshot.tail(), (11, hash(&records[2])));
    for (verified, original) in snapshot.records().iter().zip(&records) {
        assert_eq!(verified.body, original.body);
    }
    assert!(matches!(
        HistoricalSnapshot::verify(
            7,
            records[..2].to_vec(),
            SnapshotBudget {
                records: 3,
                bytes: 4096,
            }
        ),
        Err(Error::Verification(_))
    ));
}

#[test]
fn historical_snapshot_refuses_changed_frame_or_unverified_bridge_anchor() {
    use historical::{HistoricalSnapshot, SnapshotBudget};
    let budget = SnapshotBudget {
        records: 3,
        bytes: 4096,
    };
    let first = record(8, [19; 32], vec![1]);
    let after = record(10, [20; 32], vec![3]);
    let note = chain_break(11, hash(&after), 7, 10);
    assert!(matches!(
        HistoricalSnapshot::verify(7, vec![first.clone(), after, note], budget),
        Err(Error::Verification(_))
    ));
    let mut corrupt = first.clone();
    *corrupt.body.last_mut().unwrap() ^= 1;
    assert!(matches!(
        HistoricalSnapshot::verify(7, vec![corrupt], budget),
        Err(Error::Verification(_))
    ));
    assert!(matches!(
        HistoricalSnapshot::verify(
            7,
            vec![first],
            SnapshotBudget {
                records: 1,
                bytes: 1,
            }
        ),
        Err(Error::Budget)
    ));
}

#[tokio::test]
async fn store_snapshot_binds_historical_frames_to_exact_selected_head() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let first = record(8, [19; 32], vec![1]);
    let after = record(10, [20; 32], vec![3]);
    let note = chain_break(11, hash(&after), 8, 10);
    let records = vec![first, after, note];
    // Fixture represents already imported original historical frames. This
    // deliberately does not claim that a normal append may create such a gap.
    {
        let mut state = backend.state.lock().unwrap();
        for (index, record) in records.iter().enumerate() {
            state.rows.insert(
                journal.address(b'R', index as u64 + 1),
                Secret::new(record.body.clone()),
            );
        }
        state.rows.insert(
            journal.address(b'O', 0),
            owner_bytes(store.authority().unwrap()),
        );
        state.rows.insert(
            journal.address(b'H', 0),
            Head {
                count: 3,
                sequence: 11,
                hash: hash(&records[2]),
            }
            .encode(),
        );
    }
    let budget = historical::SnapshotBudget {
        records: 3,
        bytes: 4096,
    };
    let snapshot = journal.snapshot(budget).await.unwrap();
    let mut streamed = journal.historical_replay().await.unwrap();
    for original in &records {
        assert_eq!(streamed.next().await.unwrap().unwrap().body, original.body);
    }
    let streamed_head = streamed.finish().unwrap();
    assert_eq!(streamed_head.sequence(), 11);
    assert_eq!(
        journal
            .read_verified_record(&streamed_head, 10)
            .await
            .unwrap()
            .body,
        records[1].body
    );
    assert!(matches!(
        journal.read_verified_record(&streamed_head, 9).await,
        Err(Error::Corrupt)
    ));
    assert_eq!(snapshot.head().sequence(), 11);
    assert_eq!(snapshot.records()[0].body, records[0].body);
    assert_eq!(
        journal
            .read_verified_record(snapshot.head(), 8)
            .await
            .unwrap()
            .body,
        records[0].body
    );
    // A resealed frame covered by the original quarantine bridge can retain
    // the same selected tail. It cannot replace bytes in an existing proof.
    backend.state.lock().unwrap().rows.insert(
        journal.address(b'R', 1),
        Secret::new(record(8, [19; 32], vec![9]).body),
    );
    let mut changed = journal.historical_replay().await.unwrap();
    while changed.next().await.unwrap().is_some() {}
    assert!(changed.finish().is_ok());
    assert!(matches!(
        journal.read_verified_record(&streamed_head, 8).await,
        Err(Error::Corrupt)
    ));
    assert!(matches!(
        journal.read_verified_record(snapshot.head(), 8).await,
        Err(Error::Corrupt)
    ));
    backend.state.lock().unwrap().rows.insert(
        journal.address(b'R', 1),
        Secret::new(records[0].body.clone()),
    );
    assert!(matches!(
        journal
            .selected_head_predicate(snapshot.head())
            .unwrap()
            .expected,
        ExpectedValue::Exact(_)
    ));
    set_root_epoch(&backend, 3);
    let new_store = attach_at(backend.clone(), 5, 3).await;
    let resumed = StoreJournal::new(&new_store, 7).unwrap();
    applied(
        resumed
            .cold_transfer(snapshot.head(), handover())
            .await
            .unwrap(),
    );
    let after_transfer = resumed.snapshot(budget).await.unwrap();
    let next = record(12, hash(&records[2]), vec![4]);
    applied(
        resumed
            .append(after_transfer.head(), std::slice::from_ref(&next))
            .await
            .unwrap(),
    );
    let resumed_budget = historical::SnapshotBudget {
        records: 4,
        bytes: 4096,
    };
    let complete = resumed.snapshot(resumed_budget).await.unwrap();
    assert_eq!(complete.head().sequence(), 12);
    for (verified, original) in complete.records().iter().zip(&records) {
        assert_eq!(verified.body, original.body);
    }
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .remove(&journal.address(b'R', 4));
    assert!(matches!(
        resumed.snapshot(resumed_budget).await,
        Err(Error::Corrupt)
    ));
}

fn selection(value: u8) -> Selection {
    Selection {
        operation_id: [51; 16],
        address: Address {
            namespace: *b"busbar.recover1\0",
            key: vec![51; 16],
        },
        expected: ExpectedValue::Absent,
        value: Secret::new(vec![value]),
    }
}

#[tokio::test]
async fn presealed_run_preserves_wal_recipe_and_selects_only_exact_durable_originals() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let empty = verified(&journal).await;
    assert_eq!(journal.owned_predicates(&empty).unwrap().len(), 2);
    journal.confirm_owned(&empty).await.unwrap();
    let entries = [
        busbar_kernel_wal::Entry::new(RecordClass::Transaction, vec![1])
            .under(9, 11)
            .at(13, 17),
        busbar_kernel_wal::Entry::new(RecordClass::Transaction, vec![2])
            .under(9, 11)
            .at(13, 17),
    ];
    let records = journal.seal_run(&empty, &entries).unwrap();
    assert_eq!(records[0].body, record(1, [0; 32], vec![1]).body);
    assert_eq!(records[1].body, record(2, hash(&records[0]), vec![2]).body);
    assert_eq!(
        journal.seal(&empty, entries[0].clone()).unwrap().body,
        records[0].body
    );
    assert!(backend.state.lock().unwrap().sent.is_empty());
    applied(journal.append(&empty, &records).await.unwrap());
    let proof = verified(&journal).await;
    applied(
        journal
            .select_verified(&proof, &records, selection(1))
            .await
            .unwrap(),
    );
    let state = backend.state.lock().unwrap();
    let candidate = state.sent[1].candidate();
    assert_eq!(candidate.predicates.len(), 5);
    for (ordinal, record) in records.iter().enumerate() {
        assert!(candidate.predicates.iter().any(|predicate| predicate.address == journal.address(b'R', ordinal as u64+1)
            && matches!(&predicate.expected, ExpectedValue::Exact(value) if value.expose(&crate::seal::lend()) == &record.body)));
    }
    assert_eq!(candidate.mutations.len(), 1);
    assert_eq!(
        state.rows[&selection(1).address].expose(&crate::seal::lend()),
        &[1]
    );
}

#[tokio::test]
async fn recovery_selection_unknown_retains_exact_candidate_and_rejects_changed_intent() {
    let backend = Arc::new(Backend::default());
    let (store, first) = old_journal(&backend).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let proof = verified(&journal).await;
    backend.lose_reply.store(true, Ordering::SeqCst);
    let WriteResult::Submitted(reply) = journal
        .select_verified(&proof, std::slice::from_ref(&first), selection(1))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(matches!(reply.result, SubmitResult::Uncertain));
    assert!(matches!(
        journal
            .select_verified(&proof, std::slice::from_ref(&first), selection(2))
            .await,
        Err(Error::Access(AccessError::OperationConflict))
    ));
    applied(
        journal
            .select_verified(&proof, std::slice::from_ref(&first), selection(1))
            .await
            .unwrap(),
    );
    let state = backend.state.lock().unwrap();
    assert_eq!(state.sent[1].candidate().id, state.sent[2].candidate().id);
    assert_eq!(state.sent[1].fingerprint(), state.sent[2].fingerprint());
}

#[tokio::test]
async fn recovery_selection_cancelled_candidate_cannot_select_a_changed_original_or_owner() {
    for tag in *b"ROH" {
        let backend = Arc::new(Backend::default());
        let (store, first) = old_journal(&backend).await;
        let journal = StoreJournal::new(&store, 7).unwrap();
        let proof = verified(&journal).await;
        backend.hang.store(true, Ordering::SeqCst);
        let mut future =
            Box::pin(journal.select_verified(&proof, std::slice::from_ref(&first), selection(1)));
        assert!(futures::poll!(future.as_mut()).is_pending());
        drop(future);
        backend.hang.store(false, Ordering::SeqCst);
        backend.state.lock().unwrap().rows.insert(
            journal.address(tag, if tag == b'R' { 1 } else { 0 }),
            Secret::new(vec![99]),
        );
        let WriteResult::Submitted(reply) = journal
            .select_verified(&proof, std::slice::from_ref(&first), selection(1))
            .await
            .unwrap()
        else {
            panic!()
        };
        // STORE-TRANSACTIONS section 2.3: the retry carries the same key, so the store
        // replays the cancelled send's verdict if it was evaluated. A conflict is final.
        assert!(matches!(
            reply.result,
            SubmitResult::Decided(ref decision) if matches!(decision.as_ref(), Decision::ConditionConflict)
        ));
        let state = backend.state.lock().unwrap();
        assert_eq!(state.sent[1].candidate().id, state.sent[2].candidate().id);
        assert_eq!(state.sent[1].fingerprint(), state.sent[2].fingerprint());
        assert!(!state.rows.contains_key(&selection(1).address));
    }
}

#[tokio::test]
async fn readonly_owned_confirmation_checks_native_cold_fence_and_current_writer() {
    let backend = Arc::new(Backend::default());
    let (store, _) = old_journal(&backend).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let proof = verified(&journal).await;
    journal.confirm_owned(&proof).await.unwrap();
    set_root_epoch(&backend, 3);
    journal.confirm_selected(&proof).await.unwrap();
    assert!(matches!(
        journal.confirm_owned(&proof).await,
        Err(Error::Authority)
    ));
    let new_store = attach_at(backend.clone(), 5, 3).await;
    let resumed = StoreJournal::new(&new_store, 7).unwrap();
    assert!(matches!(
        resumed.confirm_owned(&proof).await,
        Err(Error::Authority)
    ));
    applied(resumed.cold_transfer(&proof, handover()).await.unwrap());
    assert!(matches!(
        journal.confirm_selected(&proof).await,
        Err(Error::Authority)
    ));
    resumed
        .confirm_owned(&verified(&resumed).await)
        .await
        .unwrap();
    backend.state.lock().unwrap().rows.insert(
        control_address(control::writer_key([5; 16]).to_vec()),
        Secret::new(
            control::Writer {
                retired_through: 3,
                admitted_through: 3,
            }
            .encode()
            .unwrap()
            .to_vec(),
        ),
    );
    assert!(matches!(
        resumed.confirm_owned(&verified(&resumed).await).await,
        Err(Error::Authority)
    ));
}

#[tokio::test]
async fn audited_selection_delete_is_atomic_and_unknown_replays_original_delete() {
    let backend = Arc::new(Backend::default());
    let (store, first) = old_journal(&backend).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let proof = verified(&journal).await;
    applied(
        journal
            .select_verified(&proof, std::slice::from_ref(&first), selection(1))
            .await
            .unwrap(),
    );
    backend.lose_reply.store(true, Ordering::SeqCst);
    let delete = || {
        journal.delete_verified(
            &proof,
            std::slice::from_ref(&first),
            [51; 16],
            selection(1).address,
            ExpectedValue::Exact(Secret::new(vec![1])),
        )
    };
    let WriteResult::Submitted(reply) = delete().await.unwrap() else {
        panic!()
    };
    assert!(matches!(reply.result, SubmitResult::Uncertain));
    assert!(!backend
        .state
        .lock()
        .unwrap()
        .rows
        .contains_key(&selection(1).address));
    applied(delete().await.unwrap());
    let state = backend.state.lock().unwrap();
    assert_eq!(state.sent[2].candidate().id, state.sent[3].candidate().id);
    assert_eq!(state.sent[2].fingerprint(), state.sent[3].fingerprint());
    assert!(state.rows.contains_key(&journal.address(b'R', 1)));
}

#[tokio::test]
async fn runtime_reconcile_retains_original_and_refuses_new_staging_without_retrying_forever() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone(), 4).await);
    let owner = RuntimeJournal::open(
        store,
        7,
        BufferBudget {
            records: 4,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let run = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![1],
        )])
        .unwrap();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(owner.confirm(&run).await, Err(RuntimeError::Pending));
    backend.state.lock().unwrap().receipts.clear();
    backend.expire_receipt.store(true, Ordering::SeqCst);
    assert_eq!(owner.confirm(&run).await, Err(RuntimeError::Reconcile));
    assert_eq!(owner.pending_records(), 1);
    assert_eq!(owner.confirm(&run).await, Err(RuntimeError::Reconcile));
    assert!(matches!(
        owner.stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![2]
        )]),
        Err(RuntimeError::Reconcile)
    ));
    let state = backend.state.lock().unwrap();
    assert_eq!(
        state.sent.len(),
        2,
        "permanent reconciliation never sends a replacement"
    );
    assert_eq!(state.sent[0].candidate().id, state.sent[1].candidate().id);
    assert_eq!(state.sent[0].fingerprint(), state.sent[1].fingerprint());
    assert!(state
        .rows
        .values()
        .any(|value| value.expose(&crate::seal::lend()) == &run.records()[0].body));
}

#[tokio::test]
async fn shared_runtime_reserves_one_original_chain_and_unknown_keeps_exact_prefix() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone(), 4).await);
    let owner = RuntimeJournal::open(
        store.clone(),
        7,
        BufferBudget {
            records: 4,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let first = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![1],
        )])
        .unwrap();
    let second = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Reconciliation,
            vec![2],
        )])
        .unwrap();
    assert_eq!(first.records()[0].node_seq, 1);
    assert_eq!(second.records()[0].node_seq, 2);
    assert_eq!(
        JournalRecord::decode(&second.records()[0].body)
            .unwrap()
            .prev_hash,
        hash(&first.records()[0])
    );
    assert!(
        backend.state.lock().unwrap().sent.is_empty(),
        "staging is memory-only"
    );
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(owner.confirm(&second).await, Err(RuntimeError::Pending));
    assert_eq!(owner.pending_records(), 2);
    owner.confirm(&second).await.unwrap();
    owner.confirm(&first).await.unwrap();
    assert_eq!(owner.pending_records(), 0);
    {
        let state = backend.state.lock().unwrap();
        assert_eq!(state.sent[0].candidate().id, state.sent[1].candidate().id);
        assert_eq!(state.sent[0].fingerprint(), state.sent[1].fingerprint());
        // Both pending runs went out as one group; its exact replay applied both.
        assert_eq!(state.sent.len(), 2);
    }
    let other = RuntimeJournal::open(
        store,
        7,
        BufferBudget {
            records: 4,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let foreign = other
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![3],
        )])
        .unwrap();
    assert_eq!(owner.confirm(&foreign).await, Err(RuntimeError::Authority));
}

#[tokio::test]
async fn runtime_cancelled_waiter_keeps_originals_and_refused_stage_keeps_sequence() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone(), 4).await);
    let owner = RuntimeJournal::open(
        store,
        7,
        BufferBudget {
            records: 1,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let run = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![1],
        )])
        .unwrap();
    assert!(matches!(
        owner.stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![2]
        )]),
        Err(RuntimeError::Budget)
    ));
    assert_eq!(owner.next_seq(), 2);
    backend.hang.store(true, Ordering::SeqCst);
    let mut future = Box::pin(owner.confirm(&run));
    assert!(futures::poll!(future.as_mut()).is_pending());
    drop(future);
    backend.hang.store(false, Ordering::SeqCst);
    owner.confirm(&run).await.unwrap();
    let second = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![2],
        )])
        .unwrap();
    assert_eq!(second.records()[0].node_seq, 2);
    let state = backend.state.lock().unwrap();
    assert_eq!(state.sent[0].candidate().id, state.sent[1].candidate().id);
    assert_eq!(state.sent[0].fingerprint(), state.sent[1].fingerprint());
}

/// PER-REQUEST-WORK-INVENTORY U1 (lock order): a confirm queued behind a
/// driver that holds the publication lock for a later ticket returns as soon as
/// its own ticket is applied, not when that driver's later commit finishes.
#[tokio::test]
async fn confirm_returns_at_own_ticket_while_a_later_driver_holds_the_lock() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone(), 4).await);
    let owner = RuntimeJournal::open(
        store,
        7,
        BufferBudget {
            records: 5,
            bytes: 4096,
        },
    )
    .await
    .unwrap();
    let first = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![1],
        )])
        .unwrap();
    // Grouping (0a360f025) folds pending runs into one append up to the scan limit (`attach`'s
    // 4 items), so the later run is four entries: it cannot share the earlier run's append and
    // the earlier ticket commits on its own, as this lock-order case needs.
    let second = owner
        .stage_run(
            &(0..4u8)
                .map(|n| busbar_kernel_wal::Entry::new(RecordClass::Transaction, vec![2, n]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
    backend.hold_first.store(true, Ordering::SeqCst);
    backend.hang_from.store(2, Ordering::SeqCst);
    // The later unit's confirm takes the driver first and commits the earlier
    // run (held at the barrier), then its own, which never completes.
    let later = tokio::spawn({
        let (owner, second) = (owner.clone(), second.clone());
        async move { owner.confirm(&second).await }
    });
    for _ in 0..10_000 {
        if !backend.state.lock().unwrap().sent.is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(backend.state.lock().unwrap().sent.len(), 1);
    let mut own = Box::pin(owner.confirm(&first));
    assert!(futures::poll!(own.as_mut()).is_pending());
    backend.release_first.notify_one();
    let confirmed = tokio::time::timeout(std::time::Duration::from_secs(2), own).await;
    assert_eq!(
        confirmed,
        Ok(Ok(())),
        "the earlier unit waits only for its own ticket, not the later commit"
    );
    assert!(owner.is_confirmed(&first).unwrap());
    assert!(!owner.is_confirmed(&second).unwrap());
    assert!(!later.is_finished());
    later.abort();
}
fn applied(result: WriteResult) {
    let WriteResult::Submitted(submission) = result else {
        panic!("busy")
    };
    assert!(
        matches!(submission.result, SubmitResult::Decided(d) if matches!(*d, Decision::Applied(_)))
    );
}
async fn verified(journal: &StoreJournal<'_>) -> VerifiedHead {
    let mut replay = journal.replay().await.unwrap();
    while replay.next().await.unwrap().is_some() {}
    replay.finish().unwrap()
}

fn handover() -> Handover<'static> {
    Handover {
        actor: [31; 16],
        reason: "explicit cold-cutover custody handover",
        evidence_digest: [41; 32],
    }
}

async fn old_journal(backend: &Arc<Backend>) -> (CoreStore, Record) {
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let first = record(1, [0; 32], vec![1]);
    applied(
        journal
            .append(&verified(&journal).await, std::slice::from_ref(&first))
            .await
            .unwrap(),
    );
    (store, first)
}

#[tokio::test]
async fn cold_transfer_atomically_binds_old_owner_native_fence_head_and_handover() {
    let backend = Arc::new(Backend::default());
    let (_old_store, first) = old_journal(&backend).await;
    set_root_epoch(&backend, 3);
    let store = attach_at(backend.clone(), 5, 3).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let previous = verified(&journal).await;
    applied(journal.cold_transfer(&previous, handover()).await.unwrap());
    {
        let state = backend.state.lock().unwrap();
        let candidate = state.sent[1].candidate();
        assert_eq!(candidate.predicates.len(), 5);
        for address in [
            journal.address(b'H', 0),
            journal.address(b'O', 0),
            control_address(control::DATASET_KEY.to_vec()),
            control_address(control::writer_key([5; 16]).to_vec()),
        ] {
            assert!(candidate
                .predicates
                .iter()
                .any(|predicate| predicate.address == address
                    && matches!(predicate.expected, ExpectedValue::Exact(_))));
        }
        assert_eq!(
            state.rows[&journal.address(b'R', 1)].expose(&crate::seal::lend()),
            &first.body
        );
        let metadata = state.rows[&journal.address(b'T', 3)].expose(&crate::seal::lend());
        assert_eq!(&metadata[..8], b"BBJXFER1");
        assert_eq!(
            &metadata[32..88],
            previous.head.encode().expose(&crate::seal::lend())
        );
        assert_eq!(
            &metadata[88..120],
            previous
                .owner
                .as_ref()
                .unwrap()
                .expose(&crate::seal::lend())
        );
        assert_eq!(
            &metadata[120..152],
            owner_bytes(store.authority().unwrap()).expose(&crate::seal::lend())
        );
        assert_eq!(&metadata[152..168], &[31; 16]);
        assert_eq!(
            &metadata[176..metadata.len() - 32],
            handover().reason.as_bytes()
        );
        assert_eq!(&metadata[metadata.len() - 32..], &[41; 32]);
    }
    let second = record(2, hash(&first), vec![2]);
    applied(
        journal
            .append(&verified(&journal).await, std::slice::from_ref(&second))
            .await
            .unwrap(),
    );
    assert_eq!(verified(&journal).await.hash(), hash(&second));
}

#[tokio::test]
async fn same_dataset_epoch_refuses_transfer_even_when_old_execution_is_retired() {
    let backend = Arc::new(Backend::default());
    let (_old_store, _) = old_journal(&backend).await;
    backend.state.lock().unwrap().rows.insert(
        control_address(control::writer_key([4; 16]).to_vec()),
        Secret::new(
            control::Writer {
                retired_through: 3,
                admitted_through: 3,
            }
            .encode()
            .unwrap()
            .to_vec(),
        ),
    );
    let store = attach(backend.clone(), 5).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    assert!(matches!(
        journal
            .cold_transfer(&verified(&journal).await, handover())
            .await,
        Err(Error::Authority)
    ));
    assert_eq!(backend.state.lock().unwrap().sent.len(), 1);
}

#[tokio::test]
async fn cold_transfer_requires_native_current_root_and_open_current_writer() {
    for stale_root in [false, true] {
        let backend = Arc::new(Backend::default());
        let (_old_store, _) = old_journal(&backend).await;
        set_root_epoch(&backend, 3);
        let store = attach_at(backend.clone(), 5, 3).await;
        let journal = StoreJournal::new(&store, 7).unwrap();
        let previous = verified(&journal).await;
        if stale_root {
            set_root_epoch(&backend, 2);
        } else {
            backend.state.lock().unwrap().rows.insert(
                control_address(control::writer_key([5; 16]).to_vec()),
                Secret::new(
                    control::Writer {
                        retired_through: 3,
                        admitted_through: 3,
                    }
                    .encode()
                    .unwrap()
                    .to_vec(),
                ),
            );
        }
        assert!(matches!(
            journal.cold_transfer(&previous, handover()).await,
            Err(Error::Authority)
        ));
        assert_eq!(backend.state.lock().unwrap().sent.len(), 1);
    }
}

#[tokio::test]
async fn cold_transfer_unknown_replays_identical_candidate_before_native_reread() {
    let backend = Arc::new(Backend::default());
    let (_old_store, _) = old_journal(&backend).await;
    set_root_epoch(&backend, 3);
    let store = attach_at(backend.clone(), 5, 3).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let previous = verified(&journal).await;
    backend.lose_reply.store(true, Ordering::SeqCst);
    let WriteResult::Submitted(reply) = journal.cold_transfer(&previous, handover()).await.unwrap()
    else {
        panic!()
    };
    assert!(matches!(reply.result, SubmitResult::Uncertain));
    let mut changed = handover();
    changed.evidence_digest = [42; 32];
    assert!(matches!(
        journal.cold_transfer(&previous, changed).await,
        Err(Error::Access(AccessError::OperationConflict))
    ));
    set_root_epoch(&backend, 4);
    applied(journal.cold_transfer(&previous, handover()).await.unwrap());
    let state = backend.state.lock().unwrap();
    assert_eq!(state.sent.len(), 3);
    assert_eq!(state.sent[1].candidate().id, state.sent[2].candidate().id);
    assert_eq!(state.sent[1].fingerprint(), state.sent[2].fingerprint());
}

#[tokio::test]
async fn cancelled_cold_transfer_keeps_exact_proof_and_cannot_overwrite_changed_custody() {
    for changed in *b"HODW" {
        let backend = Arc::new(Backend::default());
        let (_old_store, first) = old_journal(&backend).await;
        set_root_epoch(&backend, 3);
        let store = attach_at(backend.clone(), 5, 3).await;
        let journal = StoreJournal::new(&store, 7).unwrap();
        let previous = verified(&journal).await;
        backend.hang.store(true, Ordering::SeqCst);
        let mut future = Box::pin(journal.cold_transfer(&previous, handover()));
        assert!(futures::poll!(future.as_mut()).is_pending());
        drop(future);
        backend.hang.store(false, Ordering::SeqCst);
        let address = match changed {
            b'D' => control_address(control::DATASET_KEY.to_vec()),
            b'W' => control_address(control::writer_key([5; 16]).to_vec()),
            tag => journal.address(tag, 0),
        };
        backend
            .state
            .lock()
            .unwrap()
            .rows
            .insert(address, Secret::new(vec![99]));
        let WriteResult::Submitted(reply) =
            journal.cold_transfer(&previous, handover()).await.unwrap()
        else {
            panic!()
        };
        // STORE-TRANSACTIONS section 2.3: the retry carries the same key, so the store
        // replays the cancelled send's verdict if it was evaluated. A conflict is final.
        assert!(matches!(
            reply.result,
            SubmitResult::Decided(ref decision) if matches!(decision.as_ref(), Decision::ConditionConflict)
        ));
        let state = backend.state.lock().unwrap();
        assert_eq!(state.sent[1].candidate().id, state.sent[2].candidate().id);
        assert_eq!(state.sent[1].fingerprint(), state.sent[2].fingerprint());
        assert!(!state.rows.contains_key(&journal.address(b'T', 3)));
        assert_eq!(
            state.rows[&journal.address(b'R', 1)].expose(&crate::seal::lend()),
            &first.body
        );
    }
}

#[tokio::test]
async fn original_large_frames_and_selected_head_publish_atomically() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let old = verified(&journal).await;
    let first = record(1, [0; 32], vec![42; 70_000]);
    let second = record(2, hash(&first), b"original signed preimage".to_vec());
    applied(
        journal
            .append(&old, &[first.clone(), second.clone()])
            .await
            .unwrap(),
    );
    assert_eq!(backend.state.lock().unwrap().sent.len(), 1);
    let mut replay = journal.replay().await.unwrap();
    assert_eq!(replay.next().await.unwrap().unwrap().body, first.body);
    assert_eq!(replay.next().await.unwrap().unwrap().body, second.body);
    let proof = replay.finish().unwrap();
    assert_eq!(proof.sequence(), 2);
    assert_eq!(proof.hash(), hash(&second));

    let stale = record(1, [0; 32], b"competing genesis".to_vec());
    let WriteResult::Submitted(reply) = journal.append(&old, &[stale]).await.unwrap() else {
        panic!()
    };
    assert!(
        matches!(reply.result, SubmitResult::Decided(d) if matches!(*d, Decision::ConditionConflict))
    );
    assert_eq!(verified(&journal).await.hash(), hash(&second));
}

#[tokio::test]
async fn different_writer_can_inspect_but_cannot_adopt_old_node() {
    let backend = Arc::new(Backend::default());
    let first_store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&first_store, 7).unwrap();
    let first = record(1, [0; 32], vec![1]);
    applied(
        journal
            .append(&verified(&journal).await, std::slice::from_ref(&first))
            .await
            .unwrap(),
    );
    let other_store = attach(backend.clone(), 5).await;
    let other = StoreJournal::new(&other_store, 7).unwrap();
    let proof = verified(&other).await;
    assert!(matches!(
        other
            .append(&proof, &[record(2, hash(&first), vec![2])])
            .await,
        Err(Error::Authority)
    ));
    assert_eq!(backend.state.lock().unwrap().sent.len(), 1);
}

#[tokio::test]
async fn live_execution_epoch_promotion_preserves_the_node_writer() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let first = record(1, [0; 32], vec![1]);
    applied(
        journal
            .append(&verified(&journal).await, std::slice::from_ref(&first))
            .await
            .unwrap(),
    );
    let proof = verified(&journal).await;
    let mut authority = store.authority().unwrap();
    authority.execution_epoch += 1;
    // Startup invokes this only after the native registration grant is Applied.
    store.promote_authority(authority).unwrap();
    let second = record(2, hash(&first), vec![2]);
    applied(
        journal
            .append(&proof, std::slice::from_ref(&second))
            .await
            .unwrap(),
    );
    assert_eq!(verified(&journal).await.hash(), hash(&second));
    assert_eq!(
        backend.state.lock().unwrap().sent[1]
            .candidate()
            .id
            .execution_epoch,
        4
    );
}

#[tokio::test]
async fn uncertainty_and_cancellation_retain_exact_original_candidate() {
    for cancel in [false, true] {
        let backend = Arc::new(Backend::default());
        let store = attach(backend.clone(), 4).await;
        let journal = StoreJournal::new(&store, 7).unwrap();
        let proof = verified(&journal).await;
        let records = [record(1, [0; 32], vec![7; 2048])];
        if cancel {
            backend.hang.store(true, Ordering::SeqCst);
            let mut future = Box::pin(journal.append(&proof, &records));
            assert!(futures::poll!(future.as_mut()).is_pending());
            drop(future);
            backend.hang.store(false, Ordering::SeqCst);
        } else {
            backend.lose_reply.store(true, Ordering::SeqCst);
            let WriteResult::Submitted(reply) = journal.append(&proof, &records).await.unwrap()
            else {
                panic!()
            };
            assert!(matches!(reply.result, SubmitResult::Uncertain));
        }
        assert!(matches!(
            journal.append(&proof, &[record(1, [0; 32], vec![8])]).await,
            Err(Error::Access(AccessError::OperationConflict))
        ));
        applied(journal.append(&proof, &records).await.unwrap());
        {
            let state = backend.state.lock().unwrap();
            assert_eq!(state.sent.len(), 2);
            assert_eq!(state.sent[0].candidate().id, state.sent[1].candidate().id);
            assert_eq!(state.sent[0].fingerprint(), state.sent[1].fingerprint());
        }
        assert_eq!(verified(&journal).await.hash(), hash(&records[0]));
    }
}

#[tokio::test]
async fn group_append_matches_concatenated_claim() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let proof = verified(&journal).await;
    let a = record(1, [0; 32], vec![5; 1024]);
    let b = record(2, hash(&a), b"second run".to_vec());
    backend.hang.store(true, Ordering::SeqCst);
    {
        let runs = [std::slice::from_ref(&a), std::slice::from_ref(&b)];
        let mut future = Box::pin(journal.append_runs(&proof, &runs));
        assert!(futures::poll!(future.as_mut()).is_pending());
        drop(future);
    }
    backend.hang.store(false, Ordering::SeqCst);
    assert!(matches!(
        journal
            .append_runs(
                &proof,
                &[std::slice::from_ref(&b), std::slice::from_ref(&a)]
            )
            .await,
        Err(Error::Access(AccessError::OperationConflict))
    ));
    applied(
        journal
            .append(&proof, &[a.clone(), b.clone()])
            .await
            .unwrap(),
    );
    {
        let state = backend.state.lock().unwrap();
        assert_eq!(state.sent.len(), 2);
        assert_eq!(state.sent[0].candidate().id, state.sent[1].candidate().id);
        assert_eq!(state.sent[0].fingerprint(), state.sent[1].fingerprint());
    }
    assert_eq!(verified(&journal).await.hash(), hash(&b));
}

#[tokio::test]
async fn replay_checks_middle_records_and_requires_completion() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let first = record(1, [0; 32], vec![1]);
    let second = record(2, hash(&first), vec![2]);
    let third = record(3, hash(&second), vec![3]);
    applied(
        journal
            .append(&verified(&journal).await, &[first, second.clone(), third])
            .await
            .unwrap(),
    );
    let mut incomplete = journal.replay().await.unwrap();
    incomplete.next().await.unwrap();
    assert!(matches!(incomplete.finish(), Err(Error::IncompleteReplay)));
    let mut bad = second.body;
    *bad.last_mut().unwrap() ^= 1;
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .insert(journal.address(b'R', 2), Secret::new(bad));
    let mut replay = journal.replay().await.unwrap();
    replay.next().await.unwrap();
    assert!(matches!(replay.next().await, Err(Error::Verification(_))));
    assert!(matches!(replay.finish(), Err(Error::IncompleteReplay)));
}

#[tokio::test]
async fn replay_pins_old_prefix_across_append_and_detects_missing_tail() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let first = record(1, [0; 32], vec![1]);
    applied(
        journal
            .append(&verified(&journal).await, std::slice::from_ref(&first))
            .await
            .unwrap(),
    );
    let mut old_cursor = journal.replay().await.unwrap();
    let second = record(2, hash(&first), vec![2]);
    applied(
        journal
            .append(&verified(&journal).await, &[second])
            .await
            .unwrap(),
    );
    assert_eq!(old_cursor.next().await.unwrap().unwrap().body, first.body);
    assert!(old_cursor.next().await.unwrap().is_none());
    assert_eq!(old_cursor.finish().unwrap().sequence(), 1);
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .remove(&journal.address(b'R', 2));
    let mut cursor = journal.replay().await.unwrap();
    cursor.next().await.unwrap();
    assert!(matches!(cursor.next().await, Err(Error::Corrupt)));
}

/// The read-ahead window is sized from the previous batch's largest original. After small
/// originals it asks for many rows in one read, and a run of large originals then exceeds the
/// store's per-read byte limit. The replay still completes: a refused multi-row read is retried
/// as a one-row read before the replay fails.
#[tokio::test]
async fn replay_completes_when_a_read_ahead_window_exceeds_the_store_read_limit() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let mut previous = [0; 32];
    let mut records = Vec::new();
    for seq in 1..=16u64 {
        let fill = u8::try_from(seq).unwrap();
        let body = if seq <= 8 {
            vec![fill]
        } else {
            vec![fill; 16 * 1024]
        };
        let next = record(seq, previous, body);
        previous = hash(&next);
        records.push(next);
    }
    for group in records.chunks(4) {
        applied(
            journal
                .append(&verified(&journal).await, group)
                .await
                .unwrap(),
        );
    }
    // Every original fits one read; eight of the large ones together do not.
    backend.read_byte_limit.store(64 * 1024, Ordering::SeqCst);
    let mut replay = journal.replay().await.unwrap();
    let mut seen = 0u64;
    loop {
        match replay.next().await {
            Ok(Some(_)) => seen += 1,
            Ok(None) => break,
            Err(error) => panic!("replay failed after {seen} originals: {error:?}"),
        }
    }
    assert_eq!(seen, 16);
    assert_eq!(replay.finish().unwrap().sequence(), 16);
}

#[tokio::test]
async fn bounds_and_unported_bridge_histories_refuse_before_commit() {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone(), 4).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let proof = verified(&journal).await;
    assert!(matches!(
        journal
            .append(&proof, &[record(1, [0; 32], vec![0; 128 * 1024])])
            .await,
        Err(Error::Budget)
    ));
    assert!(matches!(
        journal.append(&proof, &[record(5, [9; 32], vec![1])]).await,
        Err(Error::UnsupportedHistory)
    ));
    let first = record(1, [0; 32], vec![1]);
    let gap = record(3, hash(&first), vec![2]);
    assert!(matches!(
        journal.append(&proof, &[first, gap]).await,
        Err(Error::UnsupportedHistory)
    ));
    assert!(backend.state.lock().unwrap().sent.is_empty());
}

#[tokio::test]
async fn verified_original_prefix_survives_append_without_granting_stale_selection() {
    let backend = Arc::new(Backend::default());
    let (store, first) = old_journal(&backend).await;
    let journal = StoreJournal::new(&store, 7).unwrap();
    let proof = verified(&journal).await;
    let unrelated = record(2, hash(&first), vec![2]);
    applied(
        journal
            .append(&proof, std::slice::from_ref(&unrelated))
            .await
            .unwrap(),
    );
    assert_eq!(
        journal.read_verified_record(&proof, 1).await.unwrap().body,
        first.body,
        "a newer selected tip does not corrupt the verified immutable prefix"
    );
    assert!(matches!(
        journal.confirm_owned(&proof).await,
        Err(Error::Authority)
    ));
    let stale = journal
        .select_verified(&proof, std::slice::from_ref(&first), selection(1))
        .await
        .unwrap();
    let WriteResult::Submitted(stale) = stale else {
        panic!("the stale candidate must receive a definitive native decision")
    };
    assert!(matches!(
        stale.result,
        SubmitResult::Decided(ref result) if matches!(**result, Decision::ConditionConflict)
    ));
    let fresh = verified(&journal).await;
    let mut retry = selection(1);
    retry.operation_id = [52; 16];
    applied(
        journal
            .select_verified(&fresh, std::slice::from_ref(&first), retry)
            .await
            .unwrap(),
    );
    {
        let state = backend.state.lock().unwrap();
        let stale = &state.sent[state.sent.len() - 2];
        let fresh = &state.sent[state.sent.len() - 1];
        assert_ne!(stale.candidate().id, fresh.candidate().id);
        assert_ne!(stale.fingerprint(), fresh.fingerprint());
    }
    backend.state.lock().unwrap().rows.insert(
        journal.address(b'R', 1),
        Secret::new(record(1, [0; 32], vec![9]).body),
    );
    assert!(matches!(
        journal.read_verified_record(&proof, 1).await,
        Err(Error::Corrupt)
    ));
}

/// Group commit (WASTE-EXPORT-HOOKS change A): runs already pending when the
/// driver takes its lock go to the store in one append, bounded by the store's
/// scan limit (4 in `attach`), and a submitted group is replayed unchanged.
async fn group_owner(backend: &Arc<Backend>) -> Arc<RuntimeJournal> {
    let store = Arc::new(attach(backend.clone(), 4).await);
    RuntimeJournal::open(
        store,
        7,
        BufferBudget {
            records: 64,
            bytes: 64 * 1024,
        },
    )
    .await
    .unwrap()
}
fn stage(owner: &RuntimeJournal, count: u8) -> Vec<Arc<StagedRun>> {
    (0..count)
        .map(|n| {
            owner
                .stage_run(&[busbar_kernel_wal::Entry::new(
                    RecordClass::Transaction,
                    vec![n],
                )])
                .unwrap()
        })
        .collect()
}
fn appended(backend: &Backend) -> Vec<PreparedCandidate> {
    std::mem::take(&mut backend.state.lock().unwrap().sent)
}
fn record_puts(candidate: &PreparedCandidate) -> usize {
    candidate
        .candidate()
        .mutations
        .iter()
        .filter(
            |m| matches!(m, Mutation::Put { address, .. } if address.key.get(24) == Some(&b'R')),
        )
        .count()
}

#[tokio::test]
async fn drive_through_groups_pending_runs() {
    let backend = Arc::new(Backend::default());
    let owner = group_owner(&backend).await;
    let runs = stage(&owner, 3);
    appended(&backend);
    owner.confirm(runs.last().unwrap()).await.unwrap();
    let sent = appended(&backend);
    assert_eq!(sent.len(), 1, "3 pending runs need one store append");
    assert_eq!(record_puts(&sent[0]), 3);
    assert!(runs.iter().all(|run| owner.is_confirmed(run).unwrap()));
    assert_eq!(owner.pending_records(), 0);
}

#[tokio::test]
async fn group_is_cut_at_the_store_scan_limit() {
    let backend = Arc::new(Backend::default());
    let owner = group_owner(&backend).await;
    let runs = stage(&owner, 8);
    appended(&backend);
    owner.flush().await.unwrap();
    let sent = appended(&backend);
    assert_eq!(
        sent.len(),
        2,
        "8 runs over a scan limit of 4 need two appends"
    );
    assert!(sent.iter().all(|append| record_puts(append) == 4));
    assert!(runs.iter().all(|run| owner.is_confirmed(run).unwrap()));
}

/// The byte half of the store's per-append limit: two 100-byte runs fill
/// `scan_bytes` exactly, so the third starts a new group, and a run that is
/// `scan_bytes` on its own is sent alone (neighbours do not join it).
#[tokio::test]
async fn group_is_cut_at_the_store_byte_limit_and_a_full_run_goes_alone() {
    let backend = Arc::new(Backend::default());
    let hdr = busbar_kernel_wal::journal::JOURNAL_HEADER_BYTES;
    let store = CoreStore::attach(
        backend.clone(),
        WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 8,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 2 * (hdr + 100),
        },
    )
    .await
    .unwrap();
    let owner = RuntimeJournal::open(
        Arc::new(store),
        7,
        BufferBudget {
            records: 64,
            bytes: 64 * 1024,
        },
    )
    .await
    .unwrap();
    let run = |len: usize| {
        owner
            .stage_run(&[busbar_kernel_wal::Entry::new(
                RecordClass::Transaction,
                vec![0; len],
            )])
            .unwrap()
    };
    let runs = [run(100), run(100), run(100), run(hdr + 200), run(100)];
    appended(&backend);
    owner.flush().await.unwrap();
    let puts: Vec<_> = appended(&backend).iter().map(record_puts).collect();
    assert_eq!(
        puts,
        [2, 1, 1, 1],
        "byte cut at 2 runs; the full-limit run is sent alone"
    );
    assert!(runs.iter().all(|run| owner.is_confirmed(run).unwrap()));
}

/// M16: a store that declares a request bound below core's own group sizing gets its groups cut to fit the bound:
/// every append the store receives encodes within it, none is refused `Overloaded`, and every run confirms.
/// Before the clamp, four 100 KiB runs (scan_items 4, scan_bytes 1 MiB) joined one group over the 256 KiB bound,
/// which the store refused `Overloaded` before it was sent.
#[tokio::test]
async fn groups_are_cut_to_the_store_declared_commit_bound_and_none_is_refused_overloaded() {
    let backend = Arc::new(Backend::default());
    let bound = 256 * 1024;
    backend.commit_byte_limit.store(bound, Ordering::SeqCst);
    let store = CoreStore::attach(
        backend.clone(),
        WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 8,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let owner = RuntimeJournal::open(
        Arc::new(store),
        7,
        BufferBudget {
            records: 64,
            bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let runs: Vec<_> = (0..6u8)
        .map(|n| {
            owner
                .stage_run(&[busbar_kernel_wal::Entry::new(
                    RecordClass::Transaction,
                    vec![n; 100 * 1024],
                )])
                .unwrap()
        })
        .collect();
    appended(&backend);
    let flushed = owner.flush().await;
    assert_eq!(
        backend.overloaded.load(Ordering::SeqCst),
        0,
        "no append is refused Overloaded by the store's declared bound"
    );
    flushed.unwrap();
    let sent = appended(&backend);
    assert!(
        sent.len() >= 3,
        "six 100 KiB runs under a 256 KiB bound need at least three appends, got {}",
        sent.len()
    );
    assert_eq!(sent.iter().map(record_puts).sum::<usize>(), 6);
    for candidate in &sent {
        let mut out = busbar_plugin_abi::host_side::out_bufs::BufQueues::global().acquire(bound);
        let key = busbar_contract::persistence::CommitKey::slotted(
            1,
            1,
            &busbar_contract::caps::SlotSeal::acquire_for_tests(),
        )
        .expect("slot 1, seq 1");
        assert!(
            busbar_ports::codec::store::encode_candidate(
                &mut out,
                candidate,
                &key,
                &busbar_contract::plugin::TestKernelSeal,
            )
            .is_ok(),
            "every append encodes within the declared bound"
        );
    }
    assert!(runs.iter().all(|run| owner.is_confirmed(run).unwrap()));
}

/// AF2 F1 (M16 reads only the declared `max_out`; a per-instance bound is interface row 12b, not
/// built): a store instance that accepts less than it declares answers a capacity refusal
/// (`Failure::Refused`) before anything applies. That is a DEFINITE no-apply, never in doubt: the
/// flush fails `Backend(Refused)`, no line is written, the journal is not failed, and once the store
/// accepts the group every run commits exactly once.
#[tokio::test]
async fn a_store_accepting_less_than_it_declares_refuses_with_no_effect_and_a_later_flush_commits_once(
) {
    let backend = Arc::new(Backend::default());
    backend
        .commit_byte_limit
        .store(256 * 1024, Ordering::SeqCst);
    backend
        .accepted_byte_limit
        .store(64 * 1024, Ordering::SeqCst);
    let store = CoreStore::attach(
        backend.clone(),
        WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 8,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let owner = RuntimeJournal::open(
        Arc::new(store),
        7,
        BufferBudget {
            records: 64,
            bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let runs: Vec<_> = (0..3u8)
        .map(|n| {
            owner
                .stage_run(&[busbar_kernel_wal::Entry::new(
                    RecordClass::Transaction,
                    vec![n; 100 * 1024],
                )])
                .unwrap()
        })
        .collect();
    appended(&backend);
    assert_eq!(
        owner.flush().await,
        Err(RuntimeError::Backend(Failure::Refused)),
        "a capacity refusal is a definite no-apply, not Pending"
    );
    assert!(backend.capacity_refused.load(Ordering::SeqCst) >= 1);
    // Counted (the stall is alarmed, never silent; designer 1 CHANGE on AF2 F1).
    assert_eq!(owner.refused_groups(), 1);
    assert_eq!(backend.overloaded.load(Ordering::SeqCst), 0);
    assert_eq!(
        appended(&backend).iter().map(record_puts).sum::<usize>(),
        0,
        "nothing applied"
    );
    assert_eq!(owner.failed(), None, "the journal is not failed");
    assert!(runs.iter().all(|run| !owner.is_confirmed(run).unwrap()));

    assert_eq!(
        owner.flush().await,
        Err(RuntimeError::Backend(Failure::Refused)),
        "refused again while the store still accepts less"
    );
    assert_eq!(owner.refused_groups(), 2, "every refusal is counted");

    backend.accepted_byte_limit.store(0, Ordering::SeqCst);
    owner.flush().await.unwrap();
    assert_eq!(
        appended(&backend).iter().map(record_puts).sum::<usize>(),
        3,
        "every run committed exactly once"
    );
    assert!(runs.iter().all(|run| owner.is_confirmed(run).unwrap()));
}

/// M16 CHANGE 1 (designer 1A, decide once): the store's declared bound is fixed per store instance, so the
/// journal reads it ONCE, when it opens, and sizes every staged run and group by that one value. Staging is on
/// the request path: it never asks the store for its bound again.
#[tokio::test]
async fn the_declared_commit_bound_is_decided_once_when_the_journal_opens() {
    let backend = Arc::new(Backend::default());
    backend
        .commit_byte_limit
        .store(256 * 1024, Ordering::SeqCst);
    let store = CoreStore::attach(
        backend.clone(),
        WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 8,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let owner = RuntimeJournal::open(
        Arc::new(store),
        7,
        BufferBudget {
            records: 64,
            bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let at_open = backend.bound_reads.load(Ordering::SeqCst);
    let runs: Vec<_> = (0..3u8)
        .map(|n| {
            owner
                .stage_run(&[busbar_kernel_wal::Entry::new(
                    RecordClass::Transaction,
                    vec![n; 1024],
                )])
                .unwrap()
        })
        .collect();
    owner.flush().await.unwrap();
    assert!(runs.iter().all(|run| owner.is_confirmed(run).unwrap()));
    assert_eq!(
        backend.bound_reads.load(Ordering::SeqCst),
        at_open,
        "staging and flushing never re-read the store's declared bound"
    );
}

/// M16 CHANGE 2 (designer 1A): a store whose declared request bound cannot hold the fixed headroom of a candidate
/// plus one record is refused when the journal opens (boot), by name, instead of being admitted and then refusing
/// every record `Budget` for ever. At the minimum bound one record of the largest money tail core writes
/// (`MAX_TAIL_BYTES`) stages and commits whatever core's own sizing is, so a single metered line above the bound,
/// which would be retried every tick and stall the node (fail closed, nothing lost), cannot occur on an admitted
/// store.
#[tokio::test]
async fn a_store_declaring_a_bound_too_small_for_one_record_is_refused_at_boot() {
    use super::runtime::{within_commit_bound, MIN_COMMIT_BOUND};
    use crate::governance::batch::tail::MAX_TAIL_BYTES;
    let one_tail = MAX_TAIL_BYTES + busbar_kernel_wal::journal::JOURNAL_HEADER_BYTES;
    for scan_items in [1, 4, 4096, usize::MAX] {
        let sized = within_commit_bound(
            Limits {
                pending_operations: 8,
                conflict_retries: 1,
                scan_items,
                scan_bytes: 32 * 1024 * 1024,
            },
            Some(MIN_COMMIT_BOUND),
        );
        assert!(
            sized.scan_items >= 1 && sized.scan_bytes >= one_tail,
            "the minimum bound holds one largest tail at scan_items {scan_items}: {sized:?}"
        );
    }
    let open = |declared: usize| async move {
        let backend = Arc::new(Backend::default());
        backend.commit_byte_limit.store(declared, Ordering::SeqCst);
        let store = CoreStore::attach(
            backend.clone(),
            WriterAuthority {
                writer_epoch: 2,
                writer: [4; 16],
                execution_epoch: 3,
            },
            Limits {
                pending_operations: 8,
                conflict_retries: 1,
                scan_items: 4096,
                scan_bytes: 32 * 1024 * 1024,
            },
        )
        .await
        .unwrap();
        appended(&backend);
        let opened = RuntimeJournal::open(
            Arc::new(store),
            7,
            BufferBudget {
                records: 64,
                bytes: 1024 * 1024,
            },
        )
        .await;
        (backend, opened)
    };
    for declared in [4096, 64 * 1024, 64 * 1024 + 512, MIN_COMMIT_BOUND - 1] {
        let (backend, opened) = open(declared).await;
        match opened {
            Err(error) => assert_eq!(
                error,
                RuntimeError::CommitBoundTooSmall {
                    declared,
                    minimum: MIN_COMMIT_BOUND,
                },
                "a declared bound of {declared} bytes is refused by name"
            ),
            Ok(_) => panic!(
                "a declared bound of {declared} bytes cannot hold one record: refused at boot"
            ),
        }
        assert!(appended(&backend).is_empty(), "nothing was written");
    }
    let (backend, opened) = open(MIN_COMMIT_BOUND).await;
    let owner = match opened {
        Ok(owner) => owner,
        Err(error) => panic!("the minimum bound is admitted: {error:?}"),
    };
    let run = owner
        .stage_run(&[busbar_kernel_wal::Entry::new(
            RecordClass::Transaction,
            vec![7; MAX_TAIL_BYTES],
        )])
        .expect("one largest tail stages under the minimum bound");
    appended(&backend);
    owner.flush().await.unwrap();
    assert_eq!(backend.overloaded.load(Ordering::SeqCst), 0);
    assert_eq!(
        appended(&backend).iter().map(record_puts).sum::<usize>(),
        1,
        "the tail committed once"
    );
    assert!(owner.is_confirmed(&run).unwrap());
}

/// The log lines `run` emits, as the operator's log shows them (no colour, no target).
fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// The number a log line states for `field` (`field=Some(N)`).
fn logged_number(text: &str, field: &str) -> Option<usize> {
    let (_, after) = text.split_once(&format!("{field}=Some("))?;
    after
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|digits| digits.parse().ok())
}

/// A journal over `backend` with core limits 4 records / 1 MiB, its three 60 KiB or 100 KiB runs staged.
async fn three_runs(
    backend: &Arc<Backend>,
    bytes: usize,
) -> (Arc<RuntimeJournal>, Vec<Arc<StagedRun>>) {
    let store = CoreStore::attach(
        backend.clone(),
        WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 8,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let owner = RuntimeJournal::open(
        Arc::new(store),
        7,
        BufferBudget {
            records: 64,
            bytes: 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let runs = (0..3u8)
        .map(|n| {
            owner
                .stage_run(&[busbar_kernel_wal::Entry::new(
                    RecordClass::Transaction,
                    vec![n; bytes],
                )])
                .unwrap()
        })
        .collect();
    appended(backend);
    (owner, runs)
}

/// M16 CHANGE 3 (designer 1A): a journal group the store refuses with no effect is reported under its own code,
/// BUSBAR-1019, with the bound the store declares, the ENCODED size of the commit request (not value plus header
/// bytes) and the kind of the refusal. Size is blamed only for the size failure: a request larger than the
/// declared bound refused `Overloaded` before it was sent. A capacity refusal of a request within the bound (a
/// store accepting less than it declares, AF2 F1) is a refusal, not a size failure.
#[test]
fn a_refused_journal_group_is_coded_with_the_declared_bound_its_encoded_size_and_the_kind() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let declared = 256 * 1024;

    // A capacity refusal: within the declared bound, above what the instance accepts.
    let backend = Arc::new(Backend::default());
    backend.commit_byte_limit.store(declared, Ordering::SeqCst);
    backend
        .accepted_byte_limit
        .store(64 * 1024, Ordering::SeqCst);
    let (flushed, text) = logged(|| {
        runtime().block_on(async {
            let (owner, _runs) = three_runs(&backend, 100 * 1024).await;
            owner.flush().await
        })
    });
    assert_eq!(flushed, Err(RuntimeError::Backend(Failure::Refused)));
    assert!(text.contains("diag=BUSBAR-1019"), "coded: {text}");
    assert!(text.contains("kind=\"refused\""), "the kind: {text}");
    assert_eq!(
        logged_number(&text, "declared"),
        Some(declared),
        "the declared bound: {text}"
    );
    let encoded = logged_number(&text, "encoded").expect("the encoded request size");
    assert!(
        encoded > 100 * 1024 && encoded > 64 * 1024 && encoded <= declared,
        "the encoded request of one 100 KiB run: {encoded}"
    );
    assert!(!text.contains("larger than"), "size is not blamed: {text}");

    // The size failure: the store now declares 128 KiB and refuses a larger request before it is sent.
    let backend = Arc::new(Backend::default());
    let (flushed, text) = logged(|| {
        runtime().block_on(async {
            let (owner, _runs) = three_runs(&backend, 60 * 1024).await;
            backend
                .commit_byte_limit
                .store(128 * 1024, Ordering::SeqCst);
            owner.flush().await
        })
    });
    assert_eq!(flushed, Err(RuntimeError::Backend(Failure::Overloaded)));
    assert!(backend.overloaded.load(Ordering::SeqCst) >= 1);
    assert!(text.contains("diag=BUSBAR-1019"), "coded: {text}");
    assert!(text.contains("kind=\"size\""), "the kind: {text}");
    assert_eq!(logged_number(&text, "declared"), Some(128 * 1024), "{text}");
    let encoded = logged_number(&text, "encoded").expect("the encoded request size");
    assert!(
        encoded > 128 * 1024 && encoded > 3 * 60 * 1024,
        "the encoded request of the three-run group: {encoded}"
    );
    assert!(text.contains("larger than"), "size is blamed: {text}");
}

/// M16: the clamp itself. No declared bound changes nothing; a bound lowers `scan_bytes` so that `scan_items`
/// records with their encoding headroom and the fixed parts of a candidate fit it, and lowers `scan_items` when
/// the bound is too small to hold that many records' headroom.
#[test]
fn the_declared_commit_bound_clamps_the_journal_sizing() {
    use super::runtime::{within_commit_bound, COMMIT_FIXED_HEADROOM, COMMIT_RECORD_HEADROOM};
    let limits = Limits {
        pending_operations: 8,
        conflict_retries: 1,
        scan_items: 4096,
        scan_bytes: 32 * 1024 * 1024,
    };
    let same = within_commit_bound(limits, None);
    assert_eq!((same.scan_items, same.scan_bytes), (4096, 32 * 1024 * 1024));
    let sixteen = 16 * 1024 * 1024;
    let clamped = within_commit_bound(limits, Some(sixteen));
    assert_eq!(clamped.scan_items, 4096);
    assert_eq!(
        clamped.scan_bytes,
        sixteen - COMMIT_FIXED_HEADROOM - 4096 * COMMIT_RECORD_HEADROOM
    );
    assert!(
        clamped.scan_bytes + clamped.scan_items * COMMIT_RECORD_HEADROOM + COMMIT_FIXED_HEADROOM
            <= sixteen
    );
    let small = COMMIT_FIXED_HEADROOM + 100 * COMMIT_RECORD_HEADROOM;
    let tight = within_commit_bound(limits, Some(small));
    assert_eq!(tight.scan_items, 50);
    assert_eq!(tight.scan_bytes, 50 * COMMIT_RECORD_HEADROOM);
    assert!(
        tight.scan_bytes + tight.scan_items * COMMIT_RECORD_HEADROOM + COMMIT_FIXED_HEADROOM
            <= small
    );
    let roomy = within_commit_bound(limits, Some(usize::MAX));
    assert_eq!(
        (roomy.scan_items, roomy.scan_bytes),
        (4096, 32 * 1024 * 1024)
    );
}

#[tokio::test]
async fn group_retry_after_uncertain_is_exact() {
    let backend = Arc::new(Backend::default());
    let owner = group_owner(&backend).await;
    let first = stage(&owner, 3);
    appended(&backend);
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        owner.confirm(first.last().unwrap()).await,
        Err(RuntimeError::Pending)
    );
    let later = stage(&owner, 2);
    owner.confirm(later.last().unwrap()).await.unwrap();
    let sent = appended(&backend);
    assert_eq!(sent.len(), 3, "first group, its exact retry, the new group");
    assert_eq!(sent[0].candidate().id, sent[1].candidate().id);
    assert_eq!(sent[0].fingerprint(), sent[1].fingerprint());
    assert_eq!(record_puts(&sent[1]), 3);
    assert_eq!(record_puts(&sent[2]), 2);
    assert!(first
        .iter()
        .chain(&later)
        .all(|run| owner.is_confirmed(run).unwrap()));
}

#[tokio::test]
async fn group_retry_after_cancel_is_exact() {
    let backend = Arc::new(Backend::default());
    let owner = group_owner(&backend).await;
    let first = stage(&owner, 3);
    appended(&backend);
    backend.hang.store(true, Ordering::SeqCst);
    let driving = tokio::spawn({
        let (owner, run) = (owner.clone(), first.last().unwrap().clone());
        async move { owner.confirm(&run).await }
    });
    while backend.state.lock().unwrap().sent.is_empty() {
        tokio::task::yield_now().await;
    }
    driving.abort();
    let _ = driving.await;
    backend.hang.store(false, Ordering::SeqCst);
    let later = stage(&owner, 2);
    owner.confirm(later.last().unwrap()).await.unwrap();
    let sent = appended(&backend);
    assert_eq!(record_puts(&sent[0]), 3, "the cancelled group");
    let fresh: Vec<_> = sent[1..]
        .iter()
        .filter(|append| append.candidate().id != sent[0].candidate().id)
        .collect();
    for replay in sent[1..]
        .iter()
        .filter(|append| append.candidate().id == sent[0].candidate().id)
    {
        assert_eq!(replay.fingerprint(), sent[0].fingerprint());
    }
    assert_eq!(
        fresh.len(),
        1,
        "runs staged after the cancel form one group"
    );
    assert_eq!(record_puts(fresh[0]), 2);
    assert!(first
        .iter()
        .chain(&later)
        .all(|run| owner.is_confirmed(run).unwrap()));
}

/// WHO: a domain owner selecting an original written before a quarantine
/// bridge (recovery after a chain break). DOES: the live selection locates it
/// by arithmetic over the open replay's segment map (W1), with no original-frame
/// read, as it does an original after the bridge. WHY: no journal replay may
/// run while appends queue behind the driver.
#[tokio::test]
async fn cold_record_before_bridge_still_selects() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone(), 4).await);
    let journal = StoreJournal::new(&store, 7).unwrap();
    let first = record(8, [19; 32], vec![1]);
    let after = record(10, [20; 32], vec![3]);
    let note = chain_break(11, hash(&after), 8, 10);
    let records = [first, after, note];
    {
        let mut state = backend.state.lock().unwrap();
        for (index, record) in records.iter().enumerate() {
            state.rows.insert(
                journal.address(b'R', index as u64 + 1),
                Secret::new(record.body.clone()),
            );
        }
        state.rows.insert(
            journal.address(b'O', 0),
            owner_bytes(store.authority().unwrap()),
        );
        state.rows.insert(
            journal.address(b'H', 0),
            Head {
                count: 3,
                sequence: 11,
                hash: hash(&records[2]),
            }
            .encode(),
        );
    }
    let live = runtime::RuntimeJournal::open(
        store.clone(),
        7,
        runtime::BufferBudget {
            records: 8,
            bytes: 64 * 1024,
        },
    )
    .await
    .unwrap();
    let probe: Arc<Mutex<Vec<bool>>> = Arc::default();
    {
        let weak = Arc::downgrade(&live);
        let probe = probe.clone();
        let originals = journal.address(b'R', 0).key[..JOURNAL.0.len() + 9].to_vec();
        *backend.on_read.lock().unwrap() = Some(Arc::new(move |read: &Read| {
            if read
                .addresses
                .iter()
                .any(|address| address.key.starts_with(&originals))
            {
                if let Some(live) = weak.upgrade() {
                    probe.lock().unwrap().push(live.driver_is_free());
                }
            }
        }));
    }
    let retained = Mutex::new(None);
    let (proof, result) = live
        .change_live(
            std::slice::from_ref(&records[0]),
            runtime::LiveChange::Select {
                selection: selection(1),
                guards: &[],
            },
            None,
            &|proof: &Arc<VerifiedHead>| *retained.lock().unwrap() = Some(proof.clone()),
        )
        .await
        .unwrap();
    applied(result);
    assert_eq!(proof.sequence(), 11);
    assert!(retained
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|kept| Arc::ptr_eq(kept, &proof)));
    assert!(
        probe.lock().unwrap().is_empty(),
        "an original before the bridge is located without reading frames"
    );
    assert_eq!(
        backend
            .state
            .lock()
            .unwrap()
            .rows
            .get(&selection(1).address),
        Some(&Secret::new(vec![1]))
    );
    let warm = Selection {
        operation_id: [52; 16],
        address: Address {
            namespace: *b"busbar.recover1\0",
            key: vec![52; 16],
        },
        expected: ExpectedValue::Absent,
        value: Secret::new(vec![2]),
    };
    let (_, result) = live
        .change_live(
            std::slice::from_ref(&records[1]),
            runtime::LiveChange::Select {
                selection: warm,
                guards: &[],
            },
            None,
            &|_: &Arc<VerifiedHead>| {},
        )
        .await
        .unwrap();
    applied(result);
    assert!(
        probe.lock().unwrap().is_empty(),
        "an original after the bridge is located without reading frames"
    );
}

/// WASTE-CORE-LIFECYCLE W1 steps 1-2: the runtime owner answers its live head and any frame's
/// ordinal without a replay, for live appends and for a reopened journal alike, and a located
/// frame is one point read.
#[tokio::test]
async fn runtime_locates_frames_without_replay_live_and_reopened() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone(), 4).await);
    let budget = BufferBudget {
        records: 4,
        bytes: 4096,
    };
    let owner = RuntimeJournal::open(store.clone(), 7, budget)
        .await
        .unwrap();
    for body in 1..=3u8 {
        let run = owner
            .stage_run(&[busbar_kernel_wal::Entry::new(
                RecordClass::Transaction,
                vec![body],
            )])
            .unwrap();
        owner.confirm(&run).await.unwrap();
    }
    let before = replays_on_this_thread();
    let proof = owner.live_proof().await.unwrap();
    let journal = StoreJournal::new(&store, 7).unwrap();
    for sequence in 1..=3u64 {
        let ordinal = owner.locate(&proof, sequence).unwrap();
        assert_eq!(
            ordinal, sequence,
            "an unbridged journal's ordinal is its sequence"
        );
        let record = journal
            .read_verified_record_at(&proof, sequence, ordinal)
            .await
            .unwrap();
        assert_eq!(record.node_seq, sequence);
    }
    assert_eq!(owner.locate(&proof, 4), Err(RuntimeError::Invalid));
    assert_eq!(owner.locate(&proof, 0), Err(RuntimeError::Invalid));
    assert!(
        journal.read_verified_record_at(&proof, 2, 3).await.is_err(),
        "a wrong ordinal fails closed"
    );
    assert_eq!(
        replays_on_this_thread() - before,
        0,
        "live head, locate and point reads replay nothing"
    );
    drop(owner);
    let reopened = RuntimeJournal::open(store, 7, budget).await.unwrap();
    let proof = reopened.live_proof().await.unwrap();
    for sequence in 1..=3u64 {
        assert_eq!(reopened.locate(&proof, sequence).unwrap(), sequence);
    }
}

/// SEALING-FIX r20 §9 test 30, kernel parts: the Ephemeral journal cut.
#[path = "tests/journal_cut_tests.rs"]
mod cut;
