// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CORE'S OWN PROCESS STATE WHEN THE CONFIG NAMES NO STORE (UD-09, RULES D12/G: "config is literal,
//! no store named = no store").
//!
//! A config with no `store:` block has no store: no store image is admitted for it, no store instance
//! opens, the registry and `--list-plugins` show none, and nothing is kept past this process. Core
//! still needs somewhere to hold its own coordination for the life of the process (this process's
//! writer epoch and slots, its node lease, its process-scoped deployment id, its config generation,
//! its runtime journal). That is this table: the kernel's, in this process's memory, declared
//! [`Durability::Ephemeral`], never a plugin and never offered to an operator as a store.
//!
//! What it never holds is an operator's durable record. Every feature that keeps records past a
//! request (keys minted by the admin API, group budgets and spend, priced usage, the core OAuth
//! issuer, the admin config overlay) is refused by name at `--validate` and at boot when no store is
//! named (`config_validate::storeless_refusals`), and the admin verbs that would persist answer their
//! refusal naming `store:`, so no such record ever reaches this table.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, PoisonError},
};

use busbar_contract::{
    persistence::{
        control, Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision,
        Durability, ExpectedValue, Failure, Mutation, NamespaceId, Page, PersistenceBackend,
        PreparedCandidate, Read, ReadResult, Scan, PHYSICAL_VERSION,
    },
    Secret,
};

/// (writer, slot) → (seq, fingerprint, verdict): STORE-TRANSACTIONS §2.5.
type SlotRows = BTreeMap<([u8; 16], u32), (u64, [u8; 32], Verdict)>;

#[derive(Default)]
struct State {
    rows: BTreeMap<Address, Secret<Vec<u8>>>,
    slots: SlotRows,
    generations: HashMap<[u8; 16], u64>,
}

/// The process-scoped table core runs on when the config names no store. See the module docs.
pub struct Unpersisted {
    info: BackendInfo,
    state: Mutex<State>,
}

/// The one line a store-less boot says about it, in place of any store line.
pub const STORELESS_NOTICE: &str = "no `store:` is configured: nothing is kept past this process \
     (its deployment id changes at every restart), and every feature that keeps records needs a \
     `store:` block";

/// The refusal of a verb that would keep a record past this process when the config names no store.
pub const STORELESS_REFUSAL: &str = "this busbar's config names no `store:`, so nothing it keeps \
     outlives this process; add a `store:` block to keep keys, budgets and configuration edits";

/// The datasets this process opened as its process table: a store whose dataset is one of these is
/// not a configured store, and a verb that would keep a record in it answers [`STORELESS_REFUSAL`].
static TABLES: Mutex<BTreeSet<[u8; 16]>> = Mutex::new(BTreeSet::new());

/// Whether `store` runs on this process's table (the config names no store), not on a configured store.
pub fn is_process_table(store: &crate::persistence::facade::CoreStore) -> bool {
    TABLES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&store.info().dataset.0)
}

impl Unpersisted {
    /// A fresh, empty table with identities drawn from the OS CSPRNG.
    pub fn open() -> Result<Arc<Self>, String> {
        let table = Self::draw()?;
        TABLES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(table.info.dataset.0);
        Ok(table)
    }

    fn draw() -> Result<Arc<Self>, String> {
        let draw = || -> Result<[u8; 16], String> {
            let mut bytes = [0u8; 16];
            busbar_contract::crypto::fill(&mut bytes)
                .map_err(|_| "the OS random source refused a draw".to_owned())?;
            if bytes == [0; 16] {
                return Err("the OS random source answered all zero".to_owned());
            }
            Ok(bytes)
        };
        Ok(Arc::new(Self {
            info: BackendInfo {
                dataset: DatasetId(draw()?),
                atomic_domain: draw()?,
                clock_authority: draw()?,
                physical_version: PHYSICAL_VERSION,
                durability: Durability::Ephemeral,
            },
            state: Mutex::default(),
        }))
    }

    fn observed(&self) -> ClockObservation {
        ClockObservation {
            authority: self.info.clock_authority,
            unix_seconds: crate::store::now(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    /// A row as the contract reads it: the generation namespace answers each namespace's change
    /// counter (absent until its first change); every other namespace answers its own rows.
    fn value(&self, at: &Address) -> Option<Secret<Vec<u8>>> {
        if at.namespace == control::GENERATION_NAMESPACE.0 {
            let namespace: [u8; 16] = at.key.as_slice().try_into().ok()?;
            return self
                .generations
                .get(&namespace)
                .filter(|generation| **generation != 0)
                .map(|generation| Secret::new(generation.to_le_bytes().to_vec()));
        }
        self.rows.get(at).cloned()
    }
}

impl PersistenceBackend for Unpersisted {
    fn info(&self) -> BackendInfo {
        self.info
    }

    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            if request.dataset != self.info.dataset {
                return Err(Failure::Refused);
            }
            let observed_at = self.observed();
            if request
                .time
                .is_some_and(|guard| !guard.permits(observed_at.unix_seconds))
            {
                return Ok(ReadResult::TimeGuardFailed { observed_at });
            }
            let state = self.lock();
            Ok(ReadResult::Values {
                observed_at,
                values: request.addresses.iter().map(|at| state.value(at)).collect(),
            })
        })
    }

    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            if request.dataset != self.info.dataset {
                return Err(Failure::Refused);
            }
            let state = self.lock();
            let generation = state
                .generations
                .get(&request.namespace.0)
                .copied()
                .unwrap_or(0);
            if request.generation.is_some_and(|n| n != generation) {
                return Err(Failure::StaleScan);
            }
            let seal = crate::seal::lend();
            let mut bytes = 0usize;
            let mut rows = Vec::new();
            let mut more = false;
            for (at, value) in &state.rows {
                if at.namespace != request.namespace.0
                    || !at.key.starts_with(&request.prefix)
                    || request.after.as_ref().is_some_and(|key| key >= &at.key)
                {
                    continue;
                }
                bytes = bytes.saturating_add(at.key.len() + value.expose(&seal).len());
                if rows.len() == request.max_items || bytes > request.max_bytes {
                    more = true;
                    break;
                }
                rows.push((at.clone(), value.clone()));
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

    /// STORE-TRANSACTIONS as a store keeps it: the declared control effects are checked first, a
    /// slot's evaluated sequence answers its replay (or `Stale`/`OpIdConflict`), a candidate whose
    /// writer epoch is not admitted is `Fenced` (before the dataset root exists, only Initialize is
    /// admitted), then the time guard, the predicates and the effects, all under one lock.
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            control::admit(&prepared)?;
            let candidate = prepared.candidate();
            if candidate.id.dataset != self.info.dataset {
                return Err(Failure::Refused);
            }
            let digest = prepared.fingerprint();
            let observed_at = self.observed();
            let mut state = self.lock();
            let (slot, seq) = key.wire();
            let row = (candidate.id.writer, slot);
            if !key.is_self_fenced() {
                if let Some(&(recorded, fingerprint, verdict)) = state.slots.get(&row) {
                    if seq < recorded {
                        return Ok(Decision::Stale);
                    }
                    if seq == recorded {
                        if fingerprint != digest {
                            return Ok(Decision::OpIdConflict);
                        }
                        return Ok(verdict.decision(self.info.clock_authority));
                    }
                }
            }
            if self.fenced(&state, &prepared) {
                return Ok(Decision::Fenced);
            }
            let verdict = state.evaluate(candidate, observed_at.unix_seconds);
            if !key.is_self_fenced() {
                state.slots.insert(row, (seq, digest, verdict));
            }
            Ok(verdict.decision(self.info.clock_authority))
        })
    }

    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async move {
            if dataset != self.info.dataset {
                return Err(Failure::Refused);
            }
            Ok(self.observed())
        })
    }
}

/// One evaluated verdict, as a slot row records it.
#[derive(Clone, Copy)]
enum Verdict {
    Applied,
    Conflict,
    Time(u64),
}

impl Verdict {
    fn decision(self, authority: [u8; 16]) -> Decision {
        match self {
            Self::Applied => Decision::Applied(Secret::new(Vec::new())),
            Self::Conflict => Decision::ConditionConflict,
            Self::Time(unix_seconds) => Decision::TimeGuardFailed {
                observed_at: ClockObservation {
                    authority,
                    unix_seconds,
                },
            },
        }
    }
}

impl Unpersisted {
    /// Whether the candidate's writer epoch is not admitted by the dataset's control rows.
    fn fenced(&self, state: &State, prepared: &PreparedCandidate) -> bool {
        let candidate = prepared.candidate();
        let seal = crate::seal::lend();
        let root = Address {
            namespace: control::NAMESPACE.0,
            key: control::DATASET_KEY.to_vec(),
        };
        let Some(root) = state.rows.get(&root) else {
            return state
                .rows
                .keys()
                .any(|at| control::counts_toward_empty(NamespaceId(at.namespace)))
                || !state.slots.is_empty()
                || !control::initialization(prepared, self.info.dataset);
        };
        let Some(root) = control::Dataset::decode(root.expose(&seal)) else {
            return true;
        };
        let writer = state
            .rows
            .get(&Address {
                namespace: control::NAMESPACE.0,
                key: control::writer_key(candidate.id.writer).to_vec(),
            })
            .and_then(|value| control::Writer::decode(value.expose(&seal)));
        root.writer_epoch != candidate.id.writer_epoch
            || !writer.is_some_and(|writer| writer.admits(candidate.id.execution_epoch))
    }
}

impl State {
    fn evaluate(
        &mut self,
        candidate: &busbar_contract::persistence::Candidate,
        now: u64,
    ) -> Verdict {
        if candidate.time.is_some_and(|guard| !guard.permits(now)) {
            return Verdict::Time(now);
        }
        for predicate in &candidate.predicates {
            let found = self.value(&predicate.address);
            let holds = match &predicate.expected {
                ExpectedValue::Absent => found.is_none(),
                ExpectedValue::Exact(bytes) => found.as_ref() == Some(bytes),
            };
            if !holds {
                return Verdict::Conflict;
            }
        }
        let state = self;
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
                    if *namespace == control::SLOT_NS {
                        // A closed writer's slot rows: `prefix` is its 16-byte identity.
                        if let Ok(closed) = <[u8; 16]>::try_from(prefix.as_slice()) {
                            state.slots.retain(|(writer, _), _| *writer != closed);
                        }
                        continue;
                    }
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
            let generation = state.generations.entry(namespace).or_default();
            *generation = generation.saturating_add(1);
        }
        Verdict::Applied
    }
}

#[cfg(test)]
#[path = "tests/unpersisted_tests.rs"]
mod tests;
