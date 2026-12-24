// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared crash case (M17, `interrupted_commit_is_all_or_nothing`) reads back every address its
//! candidate writes. In-memory doubles pin it: a store that applies a cut commit whole or not at all
//! passes, and one whose cut commit differs from whole or absent by its last mutation alone is refused.

use std::sync::{Arc, Mutex};

use busbar_contract::persistence::conformance::{self as cases, Subject};
use busbar_contract::persistence::{
    Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Durability,
    Failure, Mutation, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::Secret;

/// What a cut commit leaves behind.
#[derive(Clone, Copy)]
enum Cut {
    /// Nothing.
    Nothing,
    /// Every mutation but the last.
    AllButLast,
    /// The last mutation only.
    LastOnly,
}

#[derive(Default)]
struct Held {
    rows: Vec<(Address, Secret<Vec<u8>>)>,
    armed: Option<usize>,
}

struct Double {
    cut: Cut,
    held: Mutex<Held>,
}

impl Double {
    fn new(cut: Cut) -> Self {
        Self {
            cut,
            held: Mutex::default(),
        }
    }
}

fn clock() -> ClockObservation {
    ClockObservation {
        authority: [9; 16],
        unix_seconds: 1_800_000_000,
    }
}

fn apply(rows: &mut Vec<(Address, Secret<Vec<u8>>)>, mutations: &[Mutation]) {
    for mutation in mutations {
        // The case and its bootstrap only put.
        let Mutation::Put { address, value } = mutation else {
            continue;
        };
        rows.retain(|(held, _)| held != address);
        rows.push((address.clone(), value.clone()));
    }
}

impl PersistenceBackend for Double {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            dataset: DatasetId([7; 16]),
            atomic_domain: [8; 16],
            clock_authority: [9; 16],
            physical_version: 1,
            durability: Durability::Ephemeral,
        }
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            let held = self.held.lock().unwrap();
            let value = |wanted: &Address| {
                let row = held.rows.iter().find(|(address, _)| address == wanted);
                row.map(|(_, value)| value.clone())
            };
            Ok(ReadResult::Values {
                observed_at: clock(),
                values: request.addresses.iter().map(value).collect(),
            })
        })
    }
    fn scan(&self, _: Arc<Scan>) -> Call<'_, Page> {
        unreachable!("the crash case scans nothing")
    }
    fn commit(&self, candidate: PreparedCandidate, _: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            let mut held = self.held.lock().unwrap();
            let held = &mut *held;
            let mutations = &candidate.candidate().mutations;
            if held.armed.take().is_some_and(|cut| cut < mutations.len()) {
                let last = mutations.len() - 1;
                match self.cut {
                    Cut::Nothing => {}
                    Cut::AllButLast => apply(&mut held.rows, &mutations[..last]),
                    Cut::LastOnly => apply(&mut held.rows, &mutations[last..]),
                }
                return Err(Failure::Unknown);
            }
            apply(&mut held.rows, mutations);
            Ok(Decision::Applied(Secret::new(Vec::new())))
        })
    }
    fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async { Ok(clock()) })
    }
}

impl Subject for Double {
    fn backend(&self) -> &dyn PersistenceBackend {
        self
    }
    fn slot_rows(&self, _: [u8; 16]) -> usize {
        unreachable!("the crash case counts no slot row")
    }
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
    fn interrupt_next_commit(&self, writes: usize) -> bool {
        self.held.lock().unwrap().armed = Some(writes);
        true
    }
}

fn run(cut: Cut) -> usize {
    let store = Double::new(cut);
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(cases::interrupted_commit_is_all_or_nothing(&store))
}

#[test]
fn a_store_that_never_tears_a_commit_passes_every_cut() {
    assert!(run(Cut::Nothing) > cases::ATOMIC_KEYS);
}

#[test]
#[should_panic(expected = "holds part of one commit")]
fn a_commit_missing_only_its_last_write_is_refused() {
    run(Cut::AllButLast);
}

#[test]
#[should_panic(expected = "holds part of one commit")]
fn a_commit_holding_only_its_last_write_is_refused() {
    run(Cut::LastOnly);
}
