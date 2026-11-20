// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN IN-TREE PRIMITIVE STORE for core's own tests (owner ruling: "core is built and tested solo").
//!
//! Core's store-backed tests used to load the busbar-store-memory product cdylib
//! (`BUSBAR_GOVERNANCE_TEST_STORE_PLUGIN`, settings `{}`), which core no longer builds. This is the
//! same contract behind [`PersistenceBackend`], in memory, keeping that product's observable rules:
//! a dataset with a fresh identity per backend, declared durable (Local) because it stands in for
//! the durable product store those tests ran against; reads and commits judged against the
//! dataset and their time guard; the generic fences supplied by core checked after slot replay;
//! control mutations admitted by core before submission; generation records adapter-owned;
//! one generation step per mutated namespace per commit; scans that refuse empty
//! limits, report a changed namespace as [`Failure::StaleScan`] unless the scan allows change, and
//! refuse a first row larger than the page; and the slot-row commit rule (STORE-TRANSACTIONS §2.5):
//! one row per (writer, slot) holding the last evaluated sequence, STALE below it, its recorded
//! verdict replayed at it, and a closed writer's rows deleted, so nothing grows with commits.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::abi::sdk::store::v4::slot::{SlotRow, Verdict};
use busbar_contract::persistence::{
    control, Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision,
    Durability, ExpectedValue, Failure, Mutation, Page, PersistenceBackend, PreparedCandidate,
    Read, ReadResult, Scan,
};
use busbar_contract::Secret;

/// The product's physical layout version (the store SDK's slot layout).
const PHYSICAL_VERSION: u32 = busbar_contract::persistence::PHYSICAL_VERSION;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A nonzero identity no other backend in this process holds.
fn identity(role: u8) -> [u8; 16] {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let mut id = [0; 16];
    id[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    id[8..12].copy_from_slice(&std::process::id().to_le_bytes());
    id[12] = role;
    id[15] = 0xb5;
    id
}

#[derive(Default)]
struct State {
    rows: BTreeMap<Address, Secret<Vec<u8>>>,
    generations: HashMap<[u8; 16], u64>,
    /// Each writer's slot rows, by slot: the last evaluated sequence and its verdict.
    slots: HashMap<[u8; 16], BTreeMap<u32, SlotRow>>,
}

impl State {
    /// The record at `at` as a reader or a predicate sees it: a generation record is the
    /// adapter-owned count of commits that mutated the namespace its key names (absent while none
    /// has), every other record is the row itself.
    fn value(&self, at: &Address) -> Option<Secret<Vec<u8>>> {
        if at.namespace != control::GENERATION_NAMESPACE.0 {
            return self.rows.get(at).cloned();
        }
        let namespace: [u8; 16] = at.key.as_slice().try_into().ok()?;
        self.generations
            .get(&namespace)
            .copied()
            .filter(|n| *n > 0)
            .map(|n| Secret::new(n.to_le_bytes().to_vec()))
    }
}

/// One ephemeral dataset.
pub(crate) struct MemoryBackend {
    info: BackendInfo,
    state: Mutex<State>,
    /// Seconds the store clock runs ahead of the system clock (a conformance clock jump).
    skew: AtomicU64,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self {
            info: BackendInfo {
                dataset: DatasetId(identity(1)),
                atomic_domain: identity(2),
                clock_authority: identity(3),
                physical_version: PHYSICAL_VERSION,
                // It stands in for the durable product store core's store-backed tests ran against
                // (tests that need an ephemeral store wrap it to say so, as `EphemeralInfo` does).
                durability: Durability::Local,
            },
            state: Mutex::new(State::default()),
            skew: AtomicU64::new(0),
        }
    }
}

impl MemoryBackend {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn observed(&self) -> ClockObservation {
        ClockObservation {
            authority: self.info.clock_authority,
            unix_seconds: now().saturating_add(self.skew.load(Ordering::Relaxed)),
        }
    }

    fn dataset(&self, dataset: DatasetId) -> Result<(), Failure> {
        if dataset == self.info.dataset {
            Ok(())
        } else {
            Err(Failure::Refused)
        }
    }

    fn commit_now(
        &self,
        prepared: &PreparedCandidate,
        key: CommitKey,
    ) -> Result<Decision, Failure> {
        control::admit(prepared)?;
        let candidate = prepared.candidate();
        self.dataset(candidate.id.dataset)?;
        let mut state = self.state();
        let observed_at = self.observed();
        let writer = candidate.id.writer;
        // The slot row precedes fences (STORE-TRANSACTIONS §2.5): a later sequence already
        // evaluated is STALE, an equal one replays its recorded verdict or is an op-id conflict.
        let slot = (!key.is_self_fenced()).then(|| key.wire());
        if let Some((index, seq)) = slot {
            if let Some(row) = state.slots.get(&writer).and_then(|rows| rows.get(&index)) {
                if seq < row.seq {
                    return Ok(Decision::Stale);
                }
                if seq == row.seq {
                    return Ok(if row.fp == prepared.fingerprint() {
                        row.replay(self.info.clock_authority).0
                    } else {
                        Decision::OpIdConflict
                    });
                }
            }
        }
        // Every evaluated verdict is recorded in the slot row, conflicts included.
        let record = |state: &mut State, verdict: Verdict| {
            if let Some((index, seq)) = slot {
                state.slots.entry(writer).or_default().insert(
                    index,
                    SlotRow {
                        seq,
                        fp: prepared.fingerprint(),
                        verdict,
                        observed: observed_at.unix_seconds,
                    },
                );
            }
        };
        for fence in control::fences(prepared) {
            let found = state.value(&fence.address);
            let matches = match &fence.expected {
                ExpectedValue::Absent => found.is_none(),
                ExpectedValue::Exact(expected) => found.as_ref() == Some(expected),
            };
            if !matches {
                return Ok(Decision::Fenced);
            }
        }
        if candidate
            .time
            .is_some_and(|guard| !guard.permits(observed_at.unix_seconds))
        {
            record(&mut state, Verdict::TimeGuard);
            return Ok(Decision::TimeGuardFailed { observed_at });
        }
        for predicate in &candidate.predicates {
            let found = state.value(&predicate.address);
            let matches = match &predicate.expected {
                ExpectedValue::Absent => found.is_none(),
                ExpectedValue::Exact(bytes) => found.as_ref() == Some(bytes),
            };
            if !matches {
                record(&mut state, Verdict::Conflict);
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
                    if *namespace == control::SLOT_NS {
                        let writer: [u8; 16] =
                            prefix.as_slice().try_into().map_err(|_| Failure::Refused)?;
                        state.slots.remove(&writer);
                        continue;
                    }
                    state.rows.retain(|at, _| {
                        !(at.namespace == namespace.0
                            && at.key.starts_with(prefix)
                            && u64::try_from(at.key.len()).is_ok_and(|n| n == *exact_key_length))
                    });
                }
            }
        }
        for namespace in changed {
            let generation = state.generations.entry(namespace).or_default();
            *generation = generation.checked_add(1).ok_or(Failure::Refused)?;
        }
        record(&mut state, Verdict::Applied);
        // Stores answer with empty bytes; the host attempt rebuilds the candidate's own result.
        Ok(Decision::Applied(Secret::default()))
    }
}

impl PersistenceBackend for MemoryBackend {
    fn info(&self) -> BackendInfo {
        self.info
    }

    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            self.dataset(request.dataset)?;
            let observed_at = self.observed();
            if request
                .time
                .is_some_and(|guard| !guard.permits(observed_at.unix_seconds))
            {
                return Ok(ReadResult::TimeGuardFailed { observed_at });
            }
            let state = self.state();
            Ok(ReadResult::Values {
                observed_at,
                values: request.addresses.iter().map(|at| state.value(at)).collect(),
            })
        })
    }

    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            self.dataset(request.dataset)?;
            if request.max_items == 0
                || request.max_bytes == 0
                || (!request.allow_change
                    && request.after.is_some()
                    && request.generation.is_none())
            {
                return Err(Failure::Refused);
            }
            let seal = busbar_kernel::seal::lend();
            let state = self.state();
            let generation = state
                .generations
                .get(&request.namespace.0)
                .copied()
                .unwrap_or(0);
            if !request.allow_change && request.generation.is_some_and(|n| n != generation) {
                return Err(Failure::StaleScan);
            }
            let mut used = 0usize;
            let mut rows = Vec::new();
            let mut more = false;
            for (at, value) in &state.rows {
                if at.namespace != request.namespace.0
                    || !at.key.starts_with(&request.prefix)
                    || request.after.as_ref().is_some_and(|after| &at.key <= after)
                {
                    continue;
                }
                let size = at.key.len() + value.expose(&seal).len();
                if rows.len() == request.max_items || size > request.max_bytes - used {
                    more = true;
                    break;
                }
                used += size;
                rows.push((at.clone(), value.clone()));
            }
            if more && rows.is_empty() {
                return Err(Failure::Refused);
            }
            Ok(Page {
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

    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async move {
            self.dataset(dataset)?;
            Ok(self.observed())
        })
    }

    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move { self.commit_now(&prepared, key) })
    }
}

/// A consistent point-in-time copy of the whole dataset, as a backend's own backup tooling takes
/// it: every row, every generation record and every writer's slot rows. The dataset identity and
/// the store clock are not in it, exactly as a real restore keeps the database and its clock.
pub(crate) struct Backup(State);

impl MemoryBackend {
    /// Take a [`Backup`] of the dataset as it stands now.
    pub(crate) fn backup(&self) -> Backup {
        let state = self.state();
        Backup(State {
            rows: state.rows.clone(),
            generations: state.generations.clone(),
            slots: state.slots.clone(),
        })
    }

    /// Restore `backup` over the dataset, off-node, as an operator does with the backend's own
    /// tooling: everything written after the backup is gone.
    pub(crate) fn restore(&self, backup: &Backup) {
        let mut state = self.state();
        state.rows = backup.0.rows.clone();
        state.generations = backup.0.generations.clone();
        state.slots = backup.0.slots.clone();
    }
}

/// The shared Store v4 conformance cases run against this store as against every store.
impl busbar_contract::persistence::conformance::Subject for MemoryBackend {
    fn backend(&self) -> &dyn PersistenceBackend {
        self
    }
    /// The writer's slot rows.
    fn slot_rows(&self, writer: [u8; 16]) -> usize {
        self.state().slots.get(&writer).map_or(0, BTreeMap::len)
    }
    fn jump_clock(&self, seconds: u64) -> bool {
        self.skew.fetch_add(seconds, Ordering::Relaxed);
        true
    }
}
