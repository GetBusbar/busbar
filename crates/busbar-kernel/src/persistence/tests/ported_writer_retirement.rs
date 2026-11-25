// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Writer retirement custody across a lost reply and a cancelled drive, ported unchanged in
//! assertions from the retired governance recovery tests. The store double here is self-contained:
//! real fence semantics (dataset root and writer control rows judged on every commit, `Exact`
//! predicates, the store's own time guard, exact-fingerprint receipts), a switch that applies a
//! commit and then loses its reply, a switch that hangs a commit forever, and a log of every
//! candidate sent.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use busbar_contract::persistence::{
    control, Address, BackendInfo, Call, ClockObservation, DatasetId, Decision, Durability,
    ExpectedValue, Failure, Mutation, Page, PersistenceBackend, PreparedCandidate, Read,
    ReadResult, Scan,
};
use busbar_contract::Secret;

use crate::persistence::boot_identity::{WriterRetirement, WriterRetirements};
use crate::persistence::facade::{CoreStore, Limits, WriterAuthority};

/// The store's clock, in unix seconds: fixed.
const NOW_S: u64 = 10;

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

/// A stored row, or the default control rows: dataset `[1; 16]` at writer epoch 2, and every
/// writer admitting execution epoch 3 (`retired_through: 2, admitted_through: 3`).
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

#[derive(Default)]
struct Backend {
    state: Mutex<State>,
    /// One-shot: the next commit applies, records its receipt, and then answers `Unknown`.
    lose_reply: AtomicBool,
    /// While set, every commit is recorded as sent and then never answers.
    hang: AtomicBool,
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
            let state = self.state.lock().unwrap();
            Ok(ReadResult::Values {
                observed_at: ClockObservation {
                    authority: [3; 16],
                    unix_seconds: NOW_S,
                },
                values: request
                    .addresses
                    .iter()
                    .map(|address| row(&state, address))
                    .collect(),
            })
        })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            let state = self.state.lock().unwrap();
            let seal = crate::seal::lend();
            let mut rows: Vec<(Address, Secret<Vec<u8>>)> = Vec::new();
            let mut bytes = 0;
            let mut next = None;
            for (at, value) in &state.rows {
                if at.namespace != request.namespace.0
                    || !at.key.starts_with(&request.prefix)
                    || request.after.as_ref().is_some_and(|after| at.key <= *after)
                {
                    continue;
                }
                if rows.len() == request.max_items
                    || bytes + at.key.len() + value.expose(&seal).len() > request.max_bytes
                {
                    next = rows.last().map(|(at, _)| at.key.clone());
                    break;
                }
                bytes += at.key.len() + value.expose(&seal).len();
                rows.push((at.clone(), value.clone()));
            }
            Ok(Page {
                generation: 0,
                rows,
                next,
            })
        })
    }
    fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async move {
            Ok(ClockObservation {
                authority: [3; 16],
                unix_seconds: NOW_S,
            })
        })
    }
    fn commit(
        &self,
        prepared: PreparedCandidate,
        _key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        self.state.lock().unwrap().sent.push(prepared.clone());
        Box::pin(async move {
            control::admit(&prepared)?;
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
            let root_raw = row(&state, &control_address(control::DATASET_KEY.to_vec())).unwrap();
            let root = control::Dataset::decode(root_raw.expose(&crate::seal::lend())).unwrap();
            let writer_raw = row(
                &state,
                &control_address(control::writer_key(candidate.id.writer).to_vec()),
            )
            .unwrap();
            let writer = control::Writer::decode(writer_raw.expose(&crate::seal::lend())).unwrap();
            if root.writer_epoch != candidate.id.writer_epoch
                || !writer.admits(candidate.id.execution_epoch)
            {
                return Ok(Decision::Fenced);
            }
            if candidate.time.is_some_and(|guard| !guard.permits(NOW_S)) {
                return Ok(Decision::TimeGuardFailed {
                    observed_at: ClockObservation {
                        authority: [3; 16],
                        unix_seconds: NOW_S,
                    },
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
                    Mutation::DeleteRange {
                        namespace,
                        prefix,
                        exact_key_length,
                    } => {
                        // A closed writer's slot records: its receipts go with them.
                        assert_eq!(*namespace, control::SLOT_NS);
                        assert_eq!(*exact_key_length, 20);
                        let writer: [u8; 16] = prefix.as_slice().try_into().unwrap();
                        let State { receipts, sent, .. } = &mut *state;
                        receipts.retain(|operation, _| {
                            !sent.iter().any(|prepared| {
                                let id = prepared.candidate().id;
                                id.writer == writer && id.operation == *operation
                            })
                        });
                    }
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
    CoreStore::attach(
        backend,
        WriterAuthority {
            writer_epoch: 2,
            writer: [writer; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 32,
            conflict_retries: 1,
            scan_items: 4,
            scan_bytes: 128 * 1024,
        },
    )
    .await
    .unwrap()
}

/// Writer `[writer; 16]`'s durable lease at writer epoch 2, expiring at `expires_ms`.
fn native_writer_lease(backend: &Backend, writer: u8, expires_ms: u64) -> Address {
    let key = [b"writer:".as_slice(), &2_u64.to_be_bytes(), &[writer; 16]].concat();
    let address = crate::persistence::scoped::migration_address(
        true,
        crate::persistence::boot_identity::INSTANCE,
        crate::persistence::boot_identity::NODE_SCHEMA,
        &key,
    )
    .unwrap();
    backend.state.lock().unwrap().rows.insert(
        address.clone(),
        Secret::new([&[writer; 16][..], &expires_ms.to_be_bytes()].concat()),
    );
    address
}

#[tokio::test]
async fn native_writer_retirement_unknown_retries_exact_fence_and_blocks_delayed_effects() {
    let backend = Arc::new(Backend::default());
    let old = attach(backend.clone(), 1).await;
    let core = attach(backend.clone(), 2).await;
    native_writer_lease(&backend, 1, 10_000);
    let delayed = PreparedCandidate::new(busbar_contract::persistence::Candidate {
        id: old.next_id().unwrap(),
        codec: busbar_contract::persistence::CANDIDATE_VERSION,
        predicates: vec![],
        mutations: vec![Mutation::Put {
            address: Address {
                namespace: [21; 16],
                key: b"delayed".to_vec(),
            },
            value: Secret::new(vec![1]),
        }],
        time: None,
        result: Secret::default(),
    })
    .unwrap();
    let owner = WriterRetirements::default();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(matches!(
        owner.retire(&core, 2, [1; 16]).await.unwrap(),
        WriterRetirement::Pending
    ));
    let fingerprint = backend
        .state
        .lock()
        .unwrap()
        .sent
        .last()
        .unwrap()
        .fingerprint();
    assert!(matches!(
        owner.retire(&core, 2, [1; 16]).await.unwrap(),
        WriterRetirement::Retired(_)
    ));
    assert_eq!(
        backend
            .state
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|candidate| candidate.fingerprint() == fingerprint)
            .count(),
        2
    );
    assert!(matches!(
        backend
            .commit(
                delayed,
                busbar_contract::persistence::CommitKey::slotted(
                    65_535,
                    1,
                    &busbar_contract::caps::SlotSeal::acquire_for_tests()
                )
                .unwrap()
            )
            .await
            .unwrap(),
        Decision::Fenced
    ));
}

#[tokio::test]
async fn native_writer_retirement_cancellation_retains_original_target_and_candidate() {
    let backend = Arc::new(Backend::default());
    let core = attach(backend.clone(), 2).await;
    native_writer_lease(&backend, 1, 10_000);
    let owner = WriterRetirements::default();
    backend.hang.store(true, Ordering::SeqCst);
    {
        let pending = owner.retire(&core, 2, [1; 16]);
        tokio::pin!(pending);
        assert!(futures::poll!(&mut pending).is_pending());
    }
    let fingerprint = backend
        .state
        .lock()
        .unwrap()
        .sent
        .last()
        .unwrap()
        .fingerprint();
    backend.hang.store(false, Ordering::SeqCst);
    assert!(matches!(
        owner.retire(&core, 2, [1; 16]).await.unwrap(),
        WriterRetirement::Retired(_)
    ));
    assert_eq!(
        backend
            .state
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|candidate| candidate.fingerprint() == fingerprint)
            .count(),
        2
    );
    assert_eq!(core.pending_operations().unwrap(), 0);
}
