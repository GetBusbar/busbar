// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared Store v4 conformance cases for the slot-row commit rule
//! (STORE-TRANSACTIONS §2.5, §8). Every store's suite runs these through its real
//! host-side backend, so the behaviour is checked in any spelling (Rust, SQL, Lua).
//!
//! Each case takes a fresh [`Subject`] over an empty dataset. Slotted keys are minted
//! with the test-only [`SlotSeal`]; this module exists only under `test-seal`.

use std::sync::Arc;

use crate::caps::SlotSeal;
use crate::persistence::{
    control, Address, AttemptId, Candidate, CommitKey, Decision, ExpectedValue, Failure, Mutation,
    NamespaceId, PersistenceBackend, Predicate, PreparedCandidate, Read, ReadResult, SelfFenced,
    TimeGuard, CANDIDATE_VERSION, MAX_SLOTS,
};
use crate::Secret;

/// The writer's peak concurrency (leased slots) in the shared [`no_growth`] case.
pub const NO_GROWTH_PEAK: u32 = 64;
/// Full slot cycles the shared [`no_growth`] case runs: half before the clock jump, half after.
pub const NO_GROWTH_CYCLES: usize = 64;
/// Commits per writer in the shared [`no_growth`] case (8.10): [`NO_GROWTH_CYCLES`] full cycles of
/// [`NO_GROWTH_PEAK`] slots, 4,096 commits.
///
/// The property is "a writer's slot rows never exceed its peak", and the row bound decides it, not
/// the count: [`no_growth`] asserts the bound after every full cycle, so a store that keeps more
/// than one row per (writer, slot) fails at the end of its second cycle, a store that compacts only
/// every N commits fails at the first cycle boundary its backlog shows at, and one that holds rows
/// for a retention window fails long before the +48 h jump. Thirty-two cycles on each side of the
/// jump give every slot many leases with ever larger sequences under both clocks.
///
/// What the old 1,000,000 count guarded implicitly is now its own case: a counter that misbehaves
/// only at a width boundary is [`counter_wrap`]'s (seeded at each boundary, committed across it),
/// and growth that shows only over a long horizon is [`LONG_HORIZON_COMMITS`], run in core against
/// the in-memory store, where a million commits take seconds. Against a real database a million
/// commits take hours (9 to 25 ms a durable commit), so every store's CI runs this count unchanged.
pub const NO_GROWTH_COMMITS: usize = NO_GROWTH_CYCLES * NO_GROWTH_PEAK as usize;
/// Commits in the long-horizon [`no_growth`] run core makes against its in-memory store
/// (2^20, at [`NO_GROWTH_PEAK`]): every slot leased 16,384 times, the bound asserted at each cycle.
pub const LONG_HORIZON_COMMITS: usize = 1 << 20;
/// The lease sequences [`counter_wrap`] commits at, ascending: each side of every signed and
/// unsigned 32- and 64-bit boundary a store could hold a sequence in, up to `u64::MAX`.
pub const WRAP_SEQS: [u64; 8] = [
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    u64::MAX - 1,
    u64::MAX,
];
/// The slots [`counter_wrap`] commits on: each side of the signed 16-bit boundary, and the last
/// slot the contract admits (`MAX_SLOTS - 1`).
pub const WRAP_SLOTS: [u32; 3] = [0x7fff, 0x8000, MAX_SLOTS - 1];
/// The store-clock jump [`no_growth`] applies between its two halves (8.10).
pub const CLOCK_JUMP_SECS: u64 = 48 * 60 * 60;

/// One store instance under test, over an empty dataset.
pub trait Subject {
    /// The real host-side backend.
    fn backend(&self) -> &dyn PersistenceBackend;
    /// Slot rows the store holds for `writer`, read natively.
    fn slot_rows(&self, writer: [u8; 16]) -> usize;
    /// Whether this subject can read the store's rows natively. A store driven through the plugin boundary
    /// keeps its rows to itself and answers `false`: a case then proves a deletion by what the contract shows
    /// (the row reads absent, the retry is fenced) and leaves the native count to the store's own native
    /// subject, which answers `true` (the default) and runs every count.
    fn counts_slot_rows(&self) -> bool {
        true
    }
    /// Move the store's authoritative clock forward. `false` when the store's clock
    /// is an external server's that a test cannot move; the case still runs.
    fn jump_clock(&self, seconds: u64) -> bool;
    /// Crash injection for [`interrupted_commit_is_all_or_nothing`] (the atomic-commit fact, M17): arm the store
    /// so that its NEXT `commit` is cut after `writes` of its own native writes, as a killed process or a lost
    /// connection cuts it, and the store is restarted over the same data before that call returns (the subject's
    /// [`Subject::backend`] is then the restarted one). Answers whether it armed. A subject that drives the store
    /// through the plugin boundary cannot reach inside a commit and answers `false` (the default); a store crate's
    /// native subject answers `true`. Nothing in this repository runs that native case: each store crate calls it from
    /// its own suite and asserts that the returned cut count is above 0.
    fn interrupt_next_commit(&self, writes: usize) -> bool {
        let _ = writes;
        false
    }
}

const NS: [u8; 16] = *b"conformance.v1\0\0";
const REGISTRAR: [u8; 16] = [0xA1; 16];
// The tested writer must be closed by a different, live stamping writer (D299 (iv)).
const CLOSER: [u8; 16] = [0xA2; 16];

fn seal() -> SlotSeal {
    SlotSeal::acquire_for_tests()
}

/// A slotted key; panics on an invalid pair (a case bug).
#[must_use]
pub fn slot(slot: u32, seq: u64) -> CommitKey {
    CommitKey::slotted(slot, seq, &seal()).expect("valid conformance slot")
}

fn self_key(candidate: &PreparedCandidate) -> CommitKey {
    CommitKey::self_fenced(
        &SelfFenced::check(candidate).expect("self-fenced conformance candidate"),
    )
}

fn op(n: u64) -> [u8; 16] {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id[15] = 0x5C;
    id
}

fn at(key: &[u8]) -> Address {
    Address {
        namespace: NS,
        key: key.to_vec(),
    }
}

fn writer_at(writer: [u8; 16]) -> Address {
    Address {
        namespace: control::NAMESPACE.0,
        key: control::writer_key(writer).to_vec(),
    }
}

fn open() -> control::Writer {
    control::Writer {
        retired_through: 0,
        admitted_through: 1,
    }
}

fn candidate(
    backend: &dyn PersistenceBackend,
    writer: [u8; 16],
    operation: [u8; 16],
    predicates: Vec<Predicate>,
    mutations: Vec<Mutation>,
) -> PreparedCandidate {
    PreparedCandidate::new(Candidate {
        id: AttemptId {
            dataset: backend.info().dataset,
            writer_epoch: 1,
            writer,
            execution_epoch: 1,
            operation,
        },
        codec: CANDIDATE_VERSION,
        predicates,
        mutations,
        time: None,
        result: Secret::new(Vec::new()),
    })
    .expect("valid conformance candidate")
}

fn put(key: &[u8], value: &[u8]) -> Mutation {
    Mutation::Put {
        address: at(key),
        value: Secret::new(value.to_vec()),
    }
}

/// The initialization candidate for an empty dataset, registering `writer`.
#[must_use]
pub fn initialization(
    backend: &dyn PersistenceBackend,
    writer: [u8; 16],
    operation: u64,
) -> PreparedCandidate {
    let root = Address {
        namespace: control::NAMESPACE.0,
        key: control::DATASET_KEY.to_vec(),
    };
    let dataset = control::Dataset {
        id: backend.info().dataset,
        writer_epoch: 1,
    };
    let mut mutations = vec![Mutation::Put {
        address: root.clone(),
        value: Secret::new(dataset.encode().expect("root").to_vec()),
    }];
    mutations.extend(control::writer_put(writer, None, open()).expect("initial writer effects"));
    candidate(
        backend,
        writer,
        op(operation),
        vec![
            Predicate {
                address: root,
                expected: ExpectedValue::Absent,
            },
            Predicate {
                address: writer_at(writer),
                expected: ExpectedValue::Absent,
            },
            Predicate {
                address: control::epoch_row(writer, 1),
                expected: ExpectedValue::Absent,
            },
        ],
        mutations,
    )
}

fn closure(
    backend: &dyn PersistenceBackend,
    writer: [u8; 16],
    operation: u64,
) -> PreparedCandidate {
    let closed = control::Writer {
        retired_through: 1,
        admitted_through: 1,
    };
    candidate(
        backend,
        CLOSER,
        op(operation),
        vec![Predicate {
            address: writer_at(writer),
            expected: ExpectedValue::Exact(Secret::new(open().encode().expect("open").to_vec())),
        }],
        control::writer_put(writer, Some(open()), closed).expect("writer closure effects"),
    )
}

async fn commit(
    backend: &dyn PersistenceBackend,
    c: &PreparedCandidate,
    key: CommitKey,
) -> Decision {
    assert_eq!(
        control::admit(c),
        Ok(()),
        "conformance candidates must declare every D299 writer effect before submission"
    );
    backend
        .commit(c.clone(), key)
        .await
        .expect("a definitive conformance answer")
}

async fn bootstrap(backend: &dyn PersistenceBackend) {
    let init = initialization(backend, CLOSER, 1);
    assert!(
        matches!(
            commit(backend, &init, self_key(&init)).await,
            Decision::Applied(_)
        ),
        "an empty dataset accepts its initialization"
    );
    let register = candidate(
        backend,
        CLOSER,
        op(2),
        vec![Predicate {
            address: writer_at(REGISTRAR),
            expected: ExpectedValue::Absent,
        }],
        control::writer_put(REGISTRAR, None, open()).expect("tested writer registration effects"),
    );
    assert!(matches!(
        commit(backend, &register, self_key(&register)).await,
        Decision::Applied(_)
    ));
}

async fn value(backend: &dyn PersistenceBackend, address: Address) -> Option<Vec<u8>> {
    let read = backend
        .read(Arc::new(Read {
            dataset: backend.info().dataset,
            addresses: vec![address],
            time: None,
        }))
        .await
        .expect("conformance read");
    match read {
        ReadResult::Values { mut values, .. } => {
            values.pop().flatten().map(|secret| secret.0.clone())
        }
        ReadResult::TimeGuardFailed { .. } => panic!("unguarded read failed its guard"),
    }
}

/// 8.1 A detached original that lands after its slot was reused gets STALE and
/// writes nothing; the op counts once and the slot's next op stays intact.
pub async fn detached_original_after_reuse(subject: &impl Subject) {
    let b = subject.backend();
    bootstrap(b).await;
    let a = candidate(b, REGISTRAR, op(10), vec![], vec![put(b"counter", b"a")]);
    // A's first send is held (never reached the store); its retry applies.
    assert!(matches!(
        commit(b, &a, slot(3, 7)).await,
        Decision::Applied(_)
    ));
    let next = candidate(b, REGISTRAR, op(11), vec![], vec![put(b"counter", b"b")]);
    assert!(matches!(
        commit(b, &next, slot(3, 8)).await,
        Decision::Applied(_)
    ));
    // The held original is released now.
    assert!(matches!(commit(b, &a, slot(3, 7)).await, Decision::Stale));
    assert_eq!(value(b, at(b"counter")).await.as_deref(), Some(&b"b"[..]));
}

/// 8.2 A lost reply on a self-fenced Initialize that applied: its `Absent(root)` fence
/// fails on retry (D299 §2.5, §8). The host readback finds its writer row and resolves
/// Applied. A peer's Initialize is FENCED too (`initialize_race_lost_reply`).
pub async fn initialize_lost_reply(subject: &impl Subject) {
    let b = subject.backend();
    let init = initialization(b, REGISTRAR, 1);
    assert!(matches!(
        commit(b, &init, self_key(&init)).await,
        Decision::Applied(_)
    ));
    assert!(matches!(
        commit(b, &init, self_key(&init)).await,
        Decision::Fenced
    ));
    assert_eq!(
        value(b, writer_at(REGISTRAR)).await.as_deref(),
        Some(&open().encode().unwrap()[..])
    );
}

// Submit both candidates before awaiting either answer. A backend may serialize them internally.
async fn competing_commits(
    b: &dyn PersistenceBackend,
    left: &PreparedCandidate,
    right: &PreparedCandidate,
) -> (Decision, Decision) {
    for candidate in [left, right] {
        assert_eq!(control::admit(candidate), Ok(()));
    }
    let left = b.commit(left.clone(), self_key(left));
    let right = b.commit(right.clone(), self_key(right));
    let (left, right) = futures::join!(left, right);
    (
        left.expect("definitive left answer"),
        right.expect("definitive right answer"),
    )
}

/// 8.2b Racing initializers: the loser's Initialize answers FENCED, as an evaluated
/// answer, and the winner's writer row is unchanged.
pub async fn initialize_race_lost_reply(subject: &impl Subject) {
    let b = subject.backend();
    let winner = initialization(b, [0xB1; 16], 1);
    let loser = initialization(b, [0xB2; 16], 2);
    let (left, right) = competing_commits(b, &winner, &loser).await;
    let (won, lost, lost_candidate) = match (left, right) {
        (Decision::Applied(_), Decision::Fenced) => ([0xB1; 16], [0xB2; 16], &loser),
        (Decision::Fenced, Decision::Applied(_)) => ([0xB2; 16], [0xB1; 16], &winner),
        pair => panic!("expected one applied initialization and one fence, got {pair:?}"),
    };
    assert!(matches!(
        commit(b, lost_candidate, self_key(lost_candidate)).await,
        Decision::Fenced
    ));
    assert_eq!(
        value(b, writer_at(won)).await.as_deref(),
        Some(&open().encode().unwrap()[..])
    );
    assert_eq!(value(b, writer_at(lost)).await, None);
    assert_eq!(
        value(b, control::epoch_row(won, 1)).await.as_deref(),
        Some(control::EPOCH_VALUE)
    );
    assert_eq!(value(b, control::epoch_row(lost, 1)).await, None);
}

/// 8.2c Racing first-start Register: the loser answers CONDITION_CONFLICT and the
/// winner's writer row stays open.
pub async fn register_race(subject: &impl Subject) {
    let b = subject.backend();
    bootstrap(b).await;
    let seed = candidate(
        b,
        REGISTRAR,
        op(20),
        vec![],
        vec![put(b"birth", b"pending")],
    );
    assert!(matches!(
        commit(b, &seed, slot(0, 1)).await,
        Decision::Applied(_)
    ));
    let register = |writer: [u8; 16], n: u64| {
        let mut mutations =
            control::writer_put(writer, None, open()).expect("registration effects");
        mutations.push(put(b"birth", &writer));
        candidate(
            b,
            REGISTRAR,
            op(n),
            vec![
                Predicate {
                    address: writer_at(writer),
                    expected: ExpectedValue::Absent,
                },
                Predicate {
                    address: at(b"birth"),
                    expected: ExpectedValue::Exact(Secret::new(b"pending".to_vec())),
                },
            ],
            mutations,
        )
    };
    let winner = register([0xC1; 16], 21);
    let loser = register([0xC2; 16], 22);
    let (left, right) = competing_commits(b, &winner, &loser).await;
    let (won, lost) = match (left, right) {
        (Decision::Applied(_), Decision::ConditionConflict) => ([0xC1; 16], [0xC2; 16]),
        (Decision::ConditionConflict, Decision::Applied(_)) => ([0xC2; 16], [0xC1; 16]),
        pair => panic!("expected one applied registration and one conflict, got {pair:?}"),
    };
    assert_eq!(value(b, at(b"birth")).await.as_deref(), Some(&won[..]));
    assert_eq!(
        value(b, writer_at(won)).await.as_deref(),
        Some(&open().encode().unwrap()[..])
    );
    assert_eq!(value(b, writer_at(lost)).await, None);
    assert_eq!(
        value(b, control::epoch_row(won, 1)).await.as_deref(),
        Some(control::EPOCH_VALUE)
    );
    assert_eq!(value(b, control::epoch_row(lost, 1)).await, None);
}

/// 8.3 Identical resends replay (one effect, including a concurrent race); a
/// recorded conflict replays even after its predicate would hold; a different body
/// at the same (slot, seq) is OPID_CONFLICT.
pub async fn duplicate_and_conflict_replay(subject: &impl Subject) {
    let b = subject.backend();
    bootstrap(b).await;
    let first = candidate(
        b,
        REGISTRAR,
        op(30),
        vec![Predicate {
            address: at(b"once"),
            expected: ExpectedValue::Absent,
        }],
        vec![put(b"once", b"1")],
    );
    assert!(matches!(
        commit(b, &first, slot(1, 1)).await,
        Decision::Applied(_)
    ));
    assert!(matches!(
        commit(b, &first, slot(1, 1)).await,
        Decision::Applied(_)
    ));
    assert_eq!(value(b, at(b"once")).await.as_deref(), Some(&b"1"[..]));
    let raced = candidate(
        b,
        REGISTRAR,
        op(31),
        vec![Predicate {
            address: at(b"race"),
            expected: ExpectedValue::Absent,
        }],
        vec![put(b"race", b"1")],
    );
    let (left, right) = futures::join!(
        b.commit(raced.clone(), slot(2, 1)),
        b.commit(raced.clone(), slot(2, 1))
    );
    for answer in [left, right] {
        // A first-use deadlock may abort one side as unknown; its retry replays.
        let answer = match answer {
            Ok(decision) => decision,
            Err(crate::persistence::Failure::Unknown) => commit(b, &raced, slot(2, 1)).await,
            Err(error) => panic!("concurrent replay failed: {error:?}"),
        };
        assert!(
            matches!(answer, Decision::Applied(_)),
            "both sides see one effect"
        );
    }
    // A conflict is recorded and replays even once its predicate holds again.
    let guarded = candidate(
        b,
        REGISTRAR,
        op(32),
        vec![Predicate {
            address: at(b"once"),
            expected: ExpectedValue::Absent,
        }],
        vec![put(b"after", b"1")],
    );
    assert!(matches!(
        commit(b, &guarded, slot(4, 1)).await,
        Decision::ConditionConflict
    ));
    let clear = candidate(
        b,
        REGISTRAR,
        op(33),
        vec![],
        vec![Mutation::Delete(at(b"once"))],
    );
    assert!(matches!(
        commit(b, &clear, slot(5, 1)).await,
        Decision::Applied(_)
    ));
    assert!(matches!(
        commit(b, &guarded, slot(4, 1)).await,
        Decision::ConditionConflict
    ));
    assert_eq!(value(b, at(b"after")).await, None);
    let other = candidate(b, REGISTRAR, op(34), vec![], vec![put(b"other", b"1")]);
    assert!(matches!(
        commit(b, &other, slot(4, 1)).await,
        Decision::OpIdConflict
    ));
    assert_eq!(value(b, at(b"other")).await, None);
}

/// 8.4 A slotted op applied, its writer was closed (rows deleted), and its retry
/// is FENCED without applying again.
pub async fn zombie_fenced_in_doubt(subject: &impl Subject) {
    let b = subject.backend();
    bootstrap(b).await;
    let x = candidate(b, REGISTRAR, op(40), vec![], vec![put(b"zombie", b"1")]);
    assert!(matches!(
        commit(b, &x, slot(6, 1)).await,
        Decision::Applied(_)
    ));
    let close = closure(b, REGISTRAR, 41);
    assert!(matches!(
        commit(b, &close, self_key(&close)).await,
        Decision::Applied(_)
    ));
    if subject.counts_slot_rows() {
        assert_eq!(
            subject.slot_rows(REGISTRAR),
            0,
            "closure deletes the writer's rows"
        );
    }
    assert_eq!(value(b, control::epoch_row(REGISTRAR, 1)).await, None);
    assert_eq!(
        value(b, control::epoch_row(CLOSER, 1)).await.as_deref(),
        Some(control::EPOCH_VALUE),
        "closure preserves the stamping writer's epoch"
    );
    assert!(matches!(commit(b, &x, slot(6, 1)).await, Decision::Fenced));
}

/// 8.10 No growth: `commits` slotted commits over `peak` slots, with a +48 h store clock
/// jump halfway, never leave more than `peak` rows for the writer. The bound is asserted
/// after every full cycle of `peak` commits and at the end, so storage that
/// grows with commits is caught while it grows, not only if it is still grown at the end.
/// `commits` must cover at least one full cycle on each side of the jump (the shared case
/// is [`NO_GROWTH_COMMITS`] at [`NO_GROWTH_PEAK`]). Returns whether the store's clock could
/// be moved.
pub async fn no_growth(subject: &impl Subject, commits: usize, peak: u32) -> bool {
    assert!(peak > 0 && peak <= MAX_SLOTS);
    let cycle = peak as usize;
    assert!(
        commits >= 2 * cycle,
        "{commits} commits do not cycle {peak} slots on both sides of the clock jump"
    );
    let bounded = |after: usize| {
        if !subject.counts_slot_rows() {
            return;
        }
        let rows = subject.slot_rows(REGISTRAR);
        assert!(
            rows <= cycle,
            "{rows} slot rows for a peak of {peak} after {after} commits"
        );
    };
    let b = subject.backend();
    bootstrap(b).await;
    let mut jumped = false;
    for n in 0..commits {
        if n > 0 && n.is_multiple_of(cycle) {
            bounded(n);
        }
        if n == commits / 2 {
            jumped = subject.jump_clock(CLOCK_JUMP_SECS);
        }
        let seq = n as u64 / u64::from(peak) + 1;
        let c = candidate(
            b,
            REGISTRAR,
            op(1_000 + n as u64),
            vec![],
            vec![put(b"hot", b"v")],
        );
        assert!(matches!(
            commit(b, &c, slot(n as u32 % peak, seq)).await,
            Decision::Applied(_)
        ));
    }
    bounded(commits);
    jumped
}

/// 8.10 Counter wrap: slot and sequence counters hold at every width boundary. On each of
/// [`WRAP_SLOTS`] the writer commits at every [`WRAP_SEQS`] sequence in turn, starting near
/// the boundary, as a long-lived writer would reach it. Each commit applies and its equal-sequence
/// replay answers its recorded Applied; a fresh candidate at the sequence just passed is STALE
/// and writes nothing, so a store that narrows or signs a sequence (and so sees the larger one as
/// smaller) is caught where it wraps. The writer ends with one row per slot it used. A
/// namespace generation is the store's own counter and cannot be seeded through the contract; the
/// long-horizon [`no_growth`] run ([`LONG_HORIZON_COMMITS`]) drives it past a million.
pub async fn counter_wrap(subject: &impl Subject) {
    let b = subject.backend();
    bootstrap(b).await;
    let mut n = 2_000;
    for (s, &index) in WRAP_SLOTS.iter().enumerate() {
        let mut passed = None;
        for &seq in &WRAP_SEQS {
            n += 1;
            let written = seq.to_be_bytes();
            let c = candidate(b, REGISTRAR, op(n), vec![], vec![put(b"wrap", &written)]);
            assert!(
                matches!(commit(b, &c, slot(index, seq)).await, Decision::Applied(_)),
                "slot {index} seq {seq:#x} did not apply"
            );
            assert!(
                matches!(commit(b, &c, slot(index, seq)).await, Decision::Applied(_)),
                "slot {index} seq {seq:#x} did not replay"
            );
            if let Some(before) = passed {
                n += 1;
                let late = candidate(b, REGISTRAR, op(n), vec![], vec![put(b"wrap", b"late")]);
                assert!(
                    matches!(commit(b, &late, slot(index, before)).await, Decision::Stale),
                    "slot {index}: seq {before:#x} after {seq:#x} was not STALE"
                );
            }
            assert_eq!(
                value(b, at(b"wrap")).await.as_deref(),
                Some(&written[..]),
                "slot {index} seq {seq:#x}"
            );
            passed = Some(seq);
        }
        if subject.counts_slot_rows() {
            let rows = subject.slot_rows(REGISTRAR);
            assert!(
                rows <= s + 1,
                "{rows} slot rows after {} wrapped slots",
                s + 1
            );
        }
    }
}

/// 8.11 A clean exit (writer closure) leaves zero rows; a crashed writer keeps at
/// most its peak concurrency of rows.
pub async fn clean_exit_and_crash(subject: &impl Subject) {
    let b = subject.backend();
    bootstrap(b).await;
    let crashed = [0xD1; 16];
    let register = candidate(
        b,
        REGISTRAR,
        op(50),
        vec![Predicate {
            address: writer_at(crashed),
            expected: ExpectedValue::Absent,
        }],
        control::writer_put(crashed, None, open()).expect("crashed writer registration effects"),
    );
    assert!(matches!(
        commit(b, &register, self_key(&register)).await,
        Decision::Applied(_)
    ));
    for n in 0..5u32 {
        let c = candidate(
            b,
            crashed,
            op(60 + u64::from(n)),
            vec![],
            vec![put(b"crash", b"v")],
        );
        assert!(matches!(
            commit(b, &c, slot(n, 1)).await,
            Decision::Applied(_)
        ));
        let c = candidate(
            b,
            REGISTRAR,
            op(70 + u64::from(n)),
            vec![],
            vec![put(b"clean", b"v")],
        );
        assert!(matches!(
            commit(b, &c, slot(n, 1)).await,
            Decision::Applied(_)
        ));
    }
    if subject.counts_slot_rows() {
        assert_eq!(subject.slot_rows(crashed), 5);
    }
    let close = closure(b, REGISTRAR, 80);
    assert!(matches!(
        commit(b, &close, self_key(&close)).await,
        Decision::Applied(_)
    ));
    if subject.counts_slot_rows() {
        assert_eq!(subject.slot_rows(REGISTRAR), 0);
    }
    assert_eq!(value(b, control::epoch_row(REGISTRAR, 1)).await, None);
    assert_eq!(
        value(b, control::epoch_row(crashed, 1)).await.as_deref(),
        Some(control::EPOCH_VALUE)
    );
    if subject.counts_slot_rows() {
        assert_eq!(
            subject.slot_rows(crashed),
            5,
            "a crashed writer keeps its peak rows"
        );
    }
}

// The atomic-commit fact (`FB_ATOMIC_COMMIT`, M17; designer M17-ATOMIC-FACT binding 1). The fact a store declares:
// one `commit` applies the slot row, every FENCE, the guard, every PREDICATE and every MUTATION together or none of
// them; every FENCE, the guard and every PREDICATE are judged before the first MUTATION is written; an answer that
// applies nothing leaves no MUTATION written, at most an evaluated verdict's own slot row (CONDITION_CONFLICT,
// TIME_GUARD_FAILED), which is never visible as data. The declaration is a claim; these cases are the proof every
// store passes before it is released with the bit.

/// Keys one atomic-commit candidate guards, puts, deletes and range-deletes: many, so a store that writes while it
/// judges is caught by a refusal on the LAST of them.
pub const ATOMIC_KEYS: usize = 32;
/// Framing headroom [`atomic_commit`] leaves under a declared commit bound for the candidate head, the fences and
/// the result (the journal's `COMMIT_FIXED_HEADROOM`, M16).
pub const BOUND_FIXED_HEADROOM: usize = 64 * 1024;
/// Framing headroom per record (a predicate or a mutation) under a declared commit bound (the journal's
/// `COMMIT_RECORD_HEADROOM`, M16).
pub const BOUND_RECORD_HEADROOM: usize = 512;
/// The largest value the bound case puts; the bound is filled with as many as fit.
const BOUND_CHUNK: usize = 60 * 1024;
/// Cut points [`interrupted_commit_is_all_or_nothing`] tries at most: every native write of one candidate.
const MAX_CUTS: usize = 2 * ATOMIC_KEYS + 16;
/// Addresses per read in the atomic cases (a store may bound one read).
const READ_CHUNK: usize = 16;

fn numbered(prefix: &str, n: usize) -> Vec<u8> {
    format!("{prefix}{n:03}").into_bytes()
}

/// One candidate at chosen epochs and guard, for the fence and guard cases.
fn attempt(
    backend: &dyn PersistenceBackend,
    writer: [u8; 16],
    (writer_epoch, execution_epoch): (u64, u64),
    operation: [u8; 16],
    predicates: Vec<Predicate>,
    mutations: Vec<Mutation>,
    time: Option<TimeGuard>,
) -> PreparedCandidate {
    PreparedCandidate::new(Candidate {
        id: AttemptId {
            dataset: backend.info().dataset,
            writer_epoch,
            writer,
            execution_epoch,
            operation,
        },
        codec: CANDIDATE_VERSION,
        predicates,
        mutations,
        time,
        result: Secret::new(Vec::new()),
    })
    .expect("valid conformance candidate")
}

fn exact(key: &[u8], value: &[u8]) -> Predicate {
    Predicate {
        address: at(key),
        expected: ExpectedValue::Exact(Secret::new(value.to_vec())),
    }
}

fn absent(key: &[u8]) -> Predicate {
    Predicate {
        address: at(key),
        expected: ExpectedValue::Absent,
    }
}

/// Values at `addresses`, in order, read [`READ_CHUNK`] at a time.
async fn values(backend: &dyn PersistenceBackend, addresses: &[Address]) -> Vec<Option<Vec<u8>>> {
    let mut out = Vec::with_capacity(addresses.len());
    for chunk in addresses.chunks(READ_CHUNK) {
        let read = backend
            .read(Arc::new(Read {
                dataset: backend.info().dataset,
                addresses: chunk.to_vec(),
                time: None,
            }))
            .await
            .expect("conformance read");
        match read {
            ReadResult::Values { values, .. } => {
                assert_eq!(values.len(), chunk.len(), "one value per address");
                out.extend(values.iter().map(|v| v.as_ref().map(|s| s.0.clone())));
            }
            ReadResult::TimeGuardFailed { .. } => panic!("unguarded read failed its guard"),
        }
    }
    out
}

/// The data the atomic cases watch: `a/` (guarded, then overwritten), `d/` (deleted), `r/` (range-deleted), `n/`
/// (created) and the `sentinel`.
struct Watched {
    addresses: Vec<Address>,
}

impl Watched {
    fn new() -> Self {
        let mut addresses = Vec::new();
        for prefix in ["a/", "n/"] {
            addresses.extend((0..ATOMIC_KEYS).map(|n| at(&numbered(prefix, n))));
        }
        for prefix in ["d/", "r/"] {
            addresses.extend((0..ATOMIC_KEYS / 4).map(|n| at(&numbered(prefix, n))));
        }
        addresses.push(at(b"sentinel"));
        Self { addresses }
    }

    async fn snapshot(&self, backend: &dyn PersistenceBackend) -> Vec<Option<Vec<u8>>> {
        values(backend, &self.addresses).await
    }
}

/// Seed what [`Watched`] watches: `a/n` = `old`, `d/` and `r/` present, `n/` absent, `sentinel` present.
async fn seed_watched(backend: &dyn PersistenceBackend, key: CommitKey) {
    let mut mutations: Vec<Mutation> = (0..ATOMIC_KEYS)
        .map(|n| put(&numbered("a/", n), b"old"))
        .collect();
    mutations.extend((0..ATOMIC_KEYS / 4).map(|n| put(&numbered("d/", n), b"doomed")));
    mutations.extend((0..ATOMIC_KEYS / 4).map(|n| put(&numbered("r/", n), b"ranged")));
    mutations.push(put(b"sentinel", b"present"));
    let seed = candidate(backend, REGISTRAR, op(100), vec![], mutations);
    assert!(
        matches!(commit(backend, &seed, key).await, Decision::Applied(_)),
        "the atomic cases' seed applies"
    );
}

/// Every predicate of the watched set that HOLDS after [`seed_watched`]: `Exact(old)` on every `a/`, `Absent` on
/// every `n/`.
fn holding() -> Vec<Predicate> {
    let mut predicates: Vec<Predicate> = (0..ATOMIC_KEYS)
        .map(|n| exact(&numbered("a/", n), b"old"))
        .collect();
    predicates.extend((0..ATOMIC_KEYS).map(|n| absent(&numbered("n/", n))));
    predicates
}

/// Every kind of mutation over the watched set: put every `a/` and `n/`, delete every `d/`, range-delete `r/`.
fn everything(tag: &[u8]) -> Vec<Mutation> {
    let mut mutations: Vec<Mutation> = (0..ATOMIC_KEYS)
        .map(|n| put(&numbered("a/", n), tag))
        .collect();
    mutations.extend((0..ATOMIC_KEYS).map(|n| put(&numbered("n/", n), tag)));
    mutations.extend((0..ATOMIC_KEYS / 4).map(|n| Mutation::Delete(at(&numbered("d/", n)))));
    mutations.push(Mutation::DeleteRange {
        namespace: NamespaceId(NS),
        prefix: b"r/".to_vec(),
        exact_key_length: numbered("r/", 0).len() as u64,
    });
    mutations
}

/// M17 (`FB_ATOMIC_COMMIT`): fences, the guard and every predicate are judged before the first mutation, and an
/// answer that applies nothing leaves no mutation written. Over one dataset, each on its own keys and slots:
///
/// 1. a predicate that fails on the LAST of many keys (absent on a present key; exact with other bytes) answers
///    CONDITION_CONFLICT and leaves every watched key as it was; its replay answers the recorded conflict and a
///    different body at its (slot, seq) is OPID_CONFLICT: its slot row is the one write, and it is not data;
/// 2. a time guard that fails, with every predicate holding, answers TIME_GUARD_FAILED and writes no mutation;
/// 3. a fence that fails (an execution epoch never admitted; a writer epoch the root does not hold) answers
///    FENCED and writes nothing, not even its slot row: a different body at the same (slot, seq) then applies;
/// 4. STALE and OPID_CONFLICT sends carrying every kind of mutation write nothing;
/// 5. two writers on overlapping predicates, submitted together: exactly one applies, whole, and none of the
///    loser's mutations is visible;
/// 6. with `bound` (the store's declared `max_commit_bytes`), a candidate filling the bound (within
///    [`BOUND_FIXED_HEADROOM`] and [`BOUND_RECORD_HEADROOM`]) whose last predicate fails writes nothing, and the
///    same candidate with its predicates holding applies whole.
///
/// The crash case (a commit cut between any two of its writes) needs the store's native subject:
/// [`interrupted_commit_is_all_or_nothing`].
pub async fn atomic_commit(subject: &impl Subject, bound: Option<usize>) {
    let b = subject.backend();
    bootstrap(b).await;
    let watched = Watched::new();
    seed_watched(b, slot(0, 1)).await;
    let before = watched.snapshot(b).await;
    assert!(
        before[ATOMIC_KEYS..2 * ATOMIC_KEYS]
            .iter()
            .all(Option::is_none)
            && before.last().is_some_and(Option::is_some),
        "the seed leaves the n/ keys absent and the sentinel present"
    );
    let unchanged = |after: Vec<Option<Vec<u8>>>, case: &str| {
        let changed: Vec<usize> = (0..after.len())
            .filter(|&i| after[i] != before[i])
            .collect();
        assert!(
            changed.is_empty(),
            "{case}: an answer that applied nothing changed {} watched key(s) (first at index {:?})",
            changed.len(),
            changed.first()
        );
    };

    // 1. The last predicate fails.
    let lasts = [
        (absent(b"sentinel"), 1u32, 200u64),
        (exact(b"sentinel", b"other"), 2, 210),
    ];
    for (last, index, n) in lasts {
        let mut predicates = holding();
        predicates.push(last);
        let doomed = candidate(b, REGISTRAR, op(n), predicates, everything(b"new"));
        assert!(
            matches!(
                commit(b, &doomed, slot(index, 1)).await,
                Decision::ConditionConflict
            ),
            "slot {index}: a failed last predicate answers CONDITION_CONFLICT"
        );
        unchanged(watched.snapshot(b).await, "a failed last predicate");
        assert!(
            matches!(
                commit(b, &doomed, slot(index, 1)).await,
                Decision::ConditionConflict
            ),
            "slot {index}: the recorded conflict replays"
        );
        let other = candidate(b, REGISTRAR, op(n + 1), vec![], vec![put(b"probe", b"1")]);
        assert!(
            matches!(
                commit(b, &other, slot(index, 1)).await,
                Decision::OpIdConflict
            ),
            "slot {index}: the conflict's slot row is recorded"
        );
        unchanged(watched.snapshot(b).await, "a conflict's replay");
        assert_eq!(
            value(b, at(b"probe")).await,
            None,
            "an OPID_CONFLICT writes nothing"
        );
    }

    // 2. The time guard fails; every predicate holds.
    let late = attempt(
        b,
        REGISTRAR,
        (1, 1),
        op(300),
        holding(),
        everything(b"new"),
        Some(TimeGuard {
            not_before: None,
            before: Some(1),
        }),
    );
    assert!(
        matches!(
            commit(b, &late, slot(3, 1)).await,
            Decision::TimeGuardFailed { .. }
        ),
        "a failed time guard answers TIME_GUARD_FAILED"
    );
    unchanged(watched.snapshot(b).await, "a failed time guard");
    assert!(
        matches!(
            commit(b, &late, slot(3, 1)).await,
            Decision::TimeGuardFailed { .. }
        ),
        "the recorded time-guard verdict replays"
    );
    unchanged(watched.snapshot(b).await, "a time-guard replay");

    // 3. A fence fails; the guard and every predicate would hold.
    for (epochs, index, n) in [((1, 2), 4u32, 400u64), ((2, 1), 5, 410)] {
        let fenced = attempt(
            b,
            REGISTRAR,
            epochs,
            op(n),
            holding(),
            everything(b"new"),
            None,
        );
        assert!(
            matches!(commit(b, &fenced, slot(index, 1)).await, Decision::Fenced),
            "epochs {epochs:?}: a failed fence answers FENCED"
        );
        unchanged(watched.snapshot(b).await, "a failed fence");
        let probe_key = numbered("p/", index as usize);
        let probe = candidate(b, REGISTRAR, op(n + 1), vec![], vec![put(&probe_key, b"1")]);
        assert!(
            matches!(commit(b, &probe, slot(index, 1)).await, Decision::Applied(_)),
            "epochs {epochs:?}: a FENCED send left no slot row, so another body applies at its (slot, seq)"
        );
        assert_eq!(value(b, at(&probe_key)).await.as_deref(), Some(&b"1"[..]));
    }

    // 4. STALE and OPID_CONFLICT carrying every kind of mutation.
    let probe = candidate(b, REGISTRAR, op(500), vec![], vec![put(b"p/stale", b"1")]);
    assert!(matches!(
        commit(b, &probe, slot(6, 2)).await,
        Decision::Applied(_)
    ));
    let stale = candidate(b, REGISTRAR, op(501), holding(), everything(b"new"));
    assert!(
        matches!(commit(b, &stale, slot(6, 1)).await, Decision::Stale),
        "an earlier sequence is STALE"
    );
    unchanged(watched.snapshot(b).await, "a STALE send");
    let rebound = candidate(b, REGISTRAR, op(502), holding(), everything(b"new"));
    assert!(
        matches!(
            commit(b, &rebound, slot(6, 2)).await,
            Decision::OpIdConflict
        ),
        "a different body at a recorded (slot, seq) is OPID_CONFLICT"
    );
    unchanged(watched.snapshot(b).await, "an OPID_CONFLICT send");

    // 5. Two writers, overlapping predicates, submitted together.
    overlapping_writers(b).await;

    // 6. At the declared bound.
    if let Some(bound) = bound {
        at_the_bound(b, bound).await;
    }

    // Nothing above applied but the probes: the watched data is still the seed.
    unchanged(watched.snapshot(b).await, "the atomic cases");
}

/// Case 5 of [`atomic_commit`]: two registered writers race on `o/shared`; each also creates its own keys.
async fn overlapping_writers(b: &dyn PersistenceBackend) {
    let side = |writer: [u8; 16], prefix: &'static str, n: u64| {
        let mut predicates = vec![absent(b"o/shared")];
        predicates.extend((0..ATOMIC_KEYS).map(|k| absent(&numbered(prefix, k))));
        let mut mutations = vec![put(b"o/shared", prefix.as_bytes())];
        mutations.extend((0..ATOMIC_KEYS).map(|k| put(&numbered(prefix, k), prefix.as_bytes())));
        candidate(b, writer, op(n), predicates, mutations)
    };
    let left = side(REGISTRAR, "l/", 600);
    let right = side(CLOSER, "q/", 601);
    for c in [&left, &right] {
        assert_eq!(control::admit(c), Ok(()));
    }
    let (l, r) = futures::join!(
        b.commit(left.clone(), slot(7, 1)),
        b.commit(right.clone(), slot(7, 1))
    );
    // A first-use deadlock may abort one side as unknown; its retry answers its one evaluation.
    let settle = |answer: Result<Decision, Failure>, c: &PreparedCandidate| {
        let c = c.clone();
        async move {
            match answer {
                Ok(decision) => decision,
                Err(Failure::Unknown) => commit(b, &c, slot(7, 1)).await,
                Err(error) => panic!("an overlapping commit failed: {error:?}"),
            }
        }
    };
    let l = settle(l, &left).await;
    let r = settle(r, &right).await;
    let (won, lost) = match (l, r) {
        (Decision::Applied(_), Decision::ConditionConflict) => ("l/", "q/"),
        (Decision::ConditionConflict, Decision::Applied(_)) => ("q/", "l/"),
        pair => panic!("expected exactly one applied and one conflict, got {pair:?}"),
    };
    assert_eq!(
        value(b, at(b"o/shared")).await.as_deref(),
        Some(won.as_bytes()),
        "the shared key holds the winner's value"
    );
    let keys = |prefix: &str| -> Vec<Address> {
        (0..ATOMIC_KEYS).map(|k| at(&numbered(prefix, k))).collect()
    };
    assert!(
        values(b, &keys(won))
            .await
            .iter()
            .all(|v| v.as_deref() == Some(won.as_bytes())),
        "the winner applied whole"
    );
    assert!(
        values(b, &keys(lost)).await.iter().all(Option::is_none),
        "none of the loser's mutations is visible"
    );
}

/// Case 6 of [`atomic_commit`]: a candidate filling `bound` (the store's declared `max_commit_bytes`).
async fn at_the_bound(b: &dyn PersistenceBackend, bound: usize) {
    assert!(
        bound > 4 * BOUND_FIXED_HEADROOM,
        "a declared commit bound of {bound} bytes cannot carry core's commits"
    );
    let room = bound - BOUND_FIXED_HEADROOM;
    let chunk = BOUND_CHUNK.min(room / 8);
    // Each put costs its value plus two records' headroom (its own and its Absent predicate's).
    let count = room / (chunk + 2 * BOUND_RECORD_HEADROOM);
    assert!(count >= 2, "the bound holds at least two values");
    let key = |n: usize| format!("b/{n:05}").into_bytes();
    let fill = |n: usize| vec![(n as u8) ^ 0x5A; chunk];
    let mutations = || -> Vec<Mutation> { (0..count).map(|n| put(&key(n), &fill(n))).collect() };
    let predicates = || -> Vec<Predicate> { (0..count).map(|n| absent(&key(n))).collect() };
    let addresses: Vec<Address> = (0..count).map(|n| at(&key(n))).collect();

    let mut failing = predicates();
    failing.push(absent(b"sentinel"));
    let doomed = candidate(b, REGISTRAR, op(700), failing, mutations());
    assert!(
        matches!(
            within_bound(b, &doomed, slot(8, 1), bound).await,
            Decision::ConditionConflict
        ),
        "a bound-filling candidate whose last predicate fails answers CONDITION_CONFLICT"
    );
    for (n, address) in addresses.iter().enumerate() {
        assert_eq!(
            value(b, address.clone()).await,
            None,
            "value {n} of {count} at the bound was written by a refused commit"
        );
    }
    let whole = candidate(b, REGISTRAR, op(701), predicates(), mutations());
    assert!(
        matches!(
            within_bound(b, &whole, slot(8, 2), bound).await,
            Decision::Applied(_)
        ),
        "a bound-filling candidate whose predicates hold applies ({count} values of {chunk} bytes, bound {bound})"
    );
    for (n, address) in addresses.iter().enumerate() {
        assert_eq!(
            value(b, address.clone()).await,
            Some(fill(n)),
            "value {n} of {count} at the bound"
        );
    }
}

/// M17 crash case (designer M17-ATOMIC-FACT binding 1): a commit cut between any two of its native writes and the
/// store restarted leaves all of the candidate or none of it, and a retry of the same (slot, seq) then leaves all
/// of it (a slot row that survived without its mutations would replay Applied over the old data: caught). Cut
/// points 0, 1, 2, ... are tried until the store reports the commit finished before the cut. Returns the number
/// of cut points exercised: 0 when the subject cannot cut a commit ([`Subject::interrupt_next_commit`] answers
/// `false`), which a store's native subject must not answer.
pub async fn interrupted_commit_is_all_or_nothing(subject: &impl Subject) -> usize {
    bootstrap(subject.backend()).await;
    // Every address the candidate writes: one left out of the readback hides a commit torn at it.
    let written = |value: &[u8]| -> Vec<Mutation> {
        let rows = (0..ATOMIC_KEYS).map(|n| put(&numbered("c/", n), value));
        rows.chain([put(b"c/marker", value)]).collect()
    };
    let mut keys: Vec<Address> = (0..ATOMIC_KEYS).map(|n| at(&numbered("c/", n))).collect();
    keys.push(at(b"c/marker"));
    let seed = candidate(subject.backend(), REGISTRAR, op(800), vec![], written(b"0"));
    assert!(matches!(
        commit(subject.backend(), &seed, slot(0, 1)).await,
        Decision::Applied(_)
    ));
    let mut current = b"0".to_vec();
    for cut in 0..MAX_CUTS {
        let next = (cut + 1).to_string().into_bytes();
        let c = candidate(
            subject.backend(),
            REGISTRAR,
            op(900 + cut as u64),
            vec![exact(&numbered("c/", 0), &current)],
            written(&next),
        );
        let key = slot(1, cut as u64 + 1);
        if !subject.interrupt_next_commit(cut) {
            return cut;
        }
        let answer = subject.backend().commit(c.clone(), key).await;
        let seen = values(subject.backend(), &keys).await;
        let all_old = seen.iter().all(|v| v.as_deref() == Some(&current[..]));
        let all_new = seen.iter().all(|v| v.as_deref() == Some(&next[..]));
        assert!(
            all_old || all_new,
            "cut after {cut} write(s): the restarted store holds part of one commit"
        );
        if all_new && matches!(answer, Ok(Decision::Applied(_))) {
            // The commit finished before the cut point: every cut inside it has been tried.
            return cut + 1;
        }
        assert!(
            matches!(commit(subject.backend(), &c, key).await, Decision::Applied(_)),
            "cut after {cut} write(s): the retry of the same (slot, seq) applies or replays Applied"
        );
        let seen = values(subject.backend(), &keys).await;
        assert!(
            seen.iter().all(|v| v.as_deref() == Some(&next[..])),
            "cut after {cut} write(s): after the retry the store holds the whole commit"
        );
        current = next;
    }
    MAX_CUTS
}

/// A commit inside the declared bound: a refusal (`Overloaded` before send, or the instance's own refusal) means the
/// bound the store declares is not the bound this instance accepts, which core sizes its commits by (M16).
async fn within_bound(
    b: &dyn PersistenceBackend,
    c: &PreparedCandidate,
    key: CommitKey,
    bound: usize,
) -> Decision {
    assert_eq!(control::admit(c), Ok(()));
    match b.commit(c.clone(), key).await {
        Ok(decision) => decision,
        Err(error) => panic!(
            "a candidate inside the declared commit bound ({bound} bytes) was not answered ({error:?}): the store \
             declares a bound this instance does not accept"
        ),
    }
}
