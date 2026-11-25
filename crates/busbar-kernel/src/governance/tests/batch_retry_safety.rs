// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 RETRY SAFETY (CN4): every operation the money cold path may send more than once lands
//! EXACTLY ONCE, and the proof is what the STORE answers, never an in-process flag or an event
//! fingerprint (the designer's requirement for `sent_here` step 2, carried to the batch).
//!
//! THE MECHANISM UNDER TEST (MONEY-COLD-PATH-BUILD §3-4 and its REVIEW, CORRECT-NOW 3/3):
//! - a tick is ONE candidate: the journal lines of this node (`R` rows, each `Absent` -> Put), the
//!   journal head row `H` moved to the last line (predicate `Exact(previous head)`), the owner row
//!   `O` (predicate `Exact(owner)`), the store's writer fence, and the money part: this node's OWN
//!   per-node rows as blind Puts of absolute totals (`node_cells::node_cell_puts`);
//! - a node is fresh per process (its writer is registered fresh at every start and `take_node`
//!   never reissues an id), so only this process can ever move this node's `H`;
//! - an in-doubt send is re-driven IDENTICALLY (the facade's retained attempt: same writer, slot and
//!   sequence), which the store answers from its slot row: `Applied` replays WITHOUT applying;
//! - a definite conflict, a fenced send or a send whose answer died is resolved by reading `H`:
//!   equal to the target this send staged = landed (an earlier attempt of this process), equal to
//!   the previous head = not landed, anything else = refused and paged;
//! - an operation that is not a line of a node sequence (an operator correction) carries a receipt
//!   keyed by its operation id, predicate `Absent`, in the SAME candidate as its effect.
//!
//! STORE-LEVEL PROOF ("Created" vs "Existing"): `Applied` is only ever the answer to THIS attempt
//! (a fresh evaluation, or the store's replay of the same (writer, slot, sequence)); an identical
//! head already in the store makes any OTHER attempt with the same bytes fail its `H` predicate
//! (`ConditionConflict`), and reading `H` then shows the head this process staged (node + count +
//! journal sequence + chain hash). [`Faulty`] records what the store port itself answered at each
//! crossing, so each test pins the store's verdict, not only what the facade reported.
//!
//! The batch commit path (B3, `money_part(node, &MoneyBatch, &own_previous_totals) -> Vec<Mutation>`
//! attached to the journal line candidate) is not on this branch: [`Flusher::prepare`] builds that
//! candidate BY HAND from the journal's own sealing, its own head predicate and `node_cell_puts`,
//! and every commit is checked by a full journal replay, so these tests pin the store-level
//! property independently of B3's code. The joiner re-points [`Flusher::prepare`] and
//! [`Flusher::money_part`] at B3's functions.
//!
//! Corrections go through C1's candidate over C2's correction rows (`correction_rows`): a
//! correction writes a row kind the batch never writes, so
//! `a_redriven_batch_never_erases_a_correction_written_to_the_same_node_row` (CN4 hole 1) is
//! GREEN with C2. Fixtures count widgets.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::persistence::{
    Address, BackendInfo, Call, Candidate, ClockObservation, CommitKey, DatasetId, Decision,
    ExpectedValue, Failure, Mutation, NamespaceId, Page, PersistenceBackend, Predicate,
    PreparedCandidate, Read, ReadResult, Scan, CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use busbar_kernel_wal::{Entry, JournalRecord, RecordClass};

use crate::off_path::governance::persistence::custody_leftover::leftover_custody;
use busbar_contract::count::Count;
use busbar_contract::count::COUNT_SCALE;
use busbar_contract::records::{MeteringDelta, OpId, VirtualKey};

use crate::governance::metering_bucket;
use crate::governance::state::ledger_adjust::Adjustment;
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, plan_correction, CorrectionOutcome, OTHER_INTENT,
};
use crate::off_path::governance::correction_cells::NodeCorrectionCells;
use crate::off_path::governance::correction_rows::read_ledger_cell;
use crate::off_path::governance::persistence::identity::key_address;
use crate::off_path::governance::persistence::ledger::receipt_row_address;
use crate::off_path::governance::persistence::node_cells::{
    node_cell_puts, read_bucket, read_metering, Counter, MeterCell, UsageCell, NODE_METERING,
    NODE_USAGE,
};
use crate::persistence::boot_identity::BootIdentity;
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::{CoreStore, PendingId};
use crate::persistence::journal::StoreJournal;
use crate::persistence::partition;
use crate::real_store::memory_backend::MemoryBackend;

// --- The journal's row layout (persistence/journal.rs), restated so the batch can be built by
// hand. Every commit below is verified by a full replay of the node's journal, so a layout that
// drifted from the journal's own would turn these tests red at the replay, not pass silently.
const JOURNAL: NamespaceId = NamespaceId(*b"busbar.journal4\0");
const HEAD_MAGIC: &[u8; 8] = b"BBJHEAD1";
const OWNER_MAGIC: &[u8; 8] = b"BBJOWN01";

const BUCKET: &str = "acme-widgets";
const WINDOW: u64 = 1_764_000_000;
const DAY: u64 = 1_763_942_400;
const LINES_PER_TICK: u64 = 2;
/// Whole widgets in exact micro-units (scale 6).
const WIDGET: i128 = 1_000_000;

// --- Fixtures ---------------------------------------------------------------------------------

fn widget_cell() -> UsageCell {
    UsageCell {
        bucket: BUCKET.into(),
        window: WINDOW,
        lane: "widget-lane".into(),
        counter: Counter::Unit("widgets".into()),
        era: String::new(),
    }
}
fn request_cell() -> UsageCell {
    UsageCell {
        bucket: BUCKET.into(),
        window: WINDOW,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    }
}
fn metered_cell() -> MeterCell {
    MeterCell {
        day: DAY,
        key_id: "key-widgets".into(),
        lane: "widget-lane".into(),
        provider: "widget-works".into(),
        priced_from_ms: 7,
        key_group_at_use: "group-widgets".into(),
        pricing_version: "v1".into(),
        counter: Counter::Unit("widgets".into()),
    }
}
/// One tick's usage: `widgets` micro-units and one admitted request.
fn tick(widgets: i128) -> Vec<(UsageCell, i128)> {
    vec![(widget_cell(), widgets), (request_cell(), 1)]
}
/// The fleet totals a reader must see.
fn totals(widgets: i128, requests: i128) -> BTreeMap<UsageCell, i128> {
    BTreeMap::from([(widget_cell(), widgets), (request_cell(), requests)])
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// --- The fault wrapper over the real in-tree store ---------------------------------------------

/// What the wrapper does to the next commit that writes an armed namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The send dies before the store: nothing applied, the sender is in doubt (`Unknown`).
    LoseBeforeWrite,
    /// The store applies; its reply is lost (`Unknown`).
    ApplyLoseReply,
    /// The store applies; the reply never comes.
    ApplyNeverAnswer,
    /// The send waits (in flight, unanswered) until `release`, then reaches the store.
    Hold,
}

/// What the STORE PORT answered at one crossing (not what the facade made of it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// The send never reached the store.
    NotReached,
    Applied,
    Conflict,
    Fenced,
    Stale,
    OpIdConflict,
    TimeGuard,
    Failed,
}
impl Seen {
    fn of(answer: &Result<Decision, Failure>) -> Self {
        match answer {
            Ok(Decision::Applied(_)) => Self::Applied,
            Ok(Decision::ConditionConflict) => Self::Conflict,
            Ok(Decision::Fenced) => Self::Fenced,
            Ok(Decision::Stale) => Self::Stale,
            Ok(Decision::OpIdConflict) => Self::OpIdConflict,
            Ok(Decision::TimeGuardFailed { .. }) => Self::TimeGuard,
            Err(_) => Self::Failed,
        }
    }
}

struct Crossed {
    namespaces: BTreeSet<[u8; 16]>,
    seen: Seen,
}

/// The real in-tree memory store (fences, slot-row replay, generations) behind faults that hit
/// only commits writing an armed namespace, so writer registration and takeover pass untouched.
struct Faulty {
    inner: Arc<MemoryBackend>,
    armed: Mutex<Vec<([u8; 16], Fault)>>,
    crossed: Mutex<Vec<Crossed>>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
impl Faulty {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(MemoryBackend::default()),
            armed: Mutex::new(Vec::new()),
            crossed: Mutex::new(Vec::new()),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        })
    }
    fn arm(&self, namespace: NamespaceId, fault: Fault) {
        lock(&self.armed).push((namespace.0, fault));
    }
    /// The store port's answers to every commit that wrote `namespace`, in order.
    fn crossings(&self, namespace: NamespaceId) -> Vec<Seen> {
        lock(&self.crossed)
            .iter()
            .filter(|crossed| crossed.namespaces.contains(&namespace.0))
            .map(|crossed| crossed.seen)
            .collect()
    }
    /// Every stored row, exposed.
    fn rows(&self) -> BTreeMap<Address, Vec<u8>> {
        let seal = crate::seal::lend();
        lock(&self.inner.state)
            .rows
            .iter()
            .map(|(at, value)| (at.clone(), value.expose(&seal).clone()))
            .collect()
    }
    /// How many commits have mutated `namespace` (the store's own generation count): a replay that
    /// applied nothing leaves it where it was, even when the bytes it would write are identical.
    fn generation(&self, namespace: NamespaceId) -> u64 {
        lock(&self.inner.state)
            .generations
            .get(&namespace.0)
            .copied()
            .unwrap_or(0)
    }
    fn note(&self, namespaces: BTreeSet<[u8; 16]>, seen: Seen) {
        lock(&self.crossed).push(Crossed { namespaces, seen });
    }
}

fn written(prepared: &PreparedCandidate) -> BTreeSet<[u8; 16]> {
    prepared
        .candidate()
        .mutations
        .iter()
        .map(|mutation| match mutation {
            Mutation::Put { address, .. } => address.namespace,
            Mutation::Delete(address) => address.namespace,
            Mutation::DeleteRange { namespace, .. } => namespace.0,
        })
        .collect()
}

impl PersistenceBackend for Faulty {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            let namespaces = written(&prepared);
            let fault = {
                let mut armed = lock(&self.armed);
                let at = armed
                    .iter()
                    .position(|(namespace, _)| namespaces.contains(namespace));
                at.map(|at| armed.remove(at).1)
            };
            if fault == Some(Fault::LoseBeforeWrite) {
                self.note(namespaces, Seen::NotReached);
                return Err(Failure::Unknown);
            }
            if fault == Some(Fault::Hold) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            let answer = self.inner.commit(prepared, key).await;
            self.note(namespaces, Seen::of(&answer));
            match fault {
                Some(Fault::ApplyLoseReply) => Err(Failure::Unknown),
                Some(Fault::ApplyNeverAnswer) => {
                    std::future::pending::<Result<Decision, Failure>>().await
                }
                _ => answer,
            }
        })
    }
}

/// One process start over the shared store: a freshly registered writer with its first start
/// published (TS `started_over`).
async fn process(faulty: &Arc<Faulty>) -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = faulty.clone();
    crate::writer_takeover::started_over(backend).await
}

// --- The journal layout and the batch candidate -----------------------------------------------

fn journal_namespace(node: u64) -> NamespaceId {
    partition::namespace(JOURNAL, &[&node.to_be_bytes()])
}
fn journal_address(node: u64, tag: u8, ordinal: u64) -> Address {
    let mut key = Vec::with_capacity(33);
    key.extend_from_slice(&JOURNAL.0);
    key.extend_from_slice(&node.to_be_bytes());
    key.push(tag);
    key.extend_from_slice(&ordinal.to_be_bytes());
    Address {
        namespace: journal_namespace(node).0,
        key,
    }
}
fn head_bytes(count: u64, sequence: u64, hash: [u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(56);
    bytes.extend_from_slice(HEAD_MAGIC);
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&sequence.to_le_bytes());
    bytes.extend_from_slice(&hash);
    bytes
}
fn owner_bytes(writer_epoch: u64, writer: [u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(OWNER_MAGIC);
    bytes.extend_from_slice(&writer_epoch.to_le_bytes());
    bytes.extend_from_slice(&writer);
    bytes
}
fn usage_partition() -> NamespaceId {
    partition::namespace(NODE_USAGE, &[&WINDOW.to_be_bytes()])
}
fn metering_partition() -> NamespaceId {
    partition::namespace(NODE_METERING, &[&DAY.to_be_bytes()])
}

fn prepared(
    store: &CoreStore,
    predicates: Vec<Predicate>,
    mutations: Vec<Mutation>,
) -> PreparedCandidate {
    PreparedCandidate::new(Candidate {
        id: store.next_id().expect("the writer stamps"),
        codec: CANDIDATE_VERSION,
        predicates,
        mutations,
        time: None,
        result: Secret::default(),
    })
    .expect("a valid candidate")
}
fn copy_expected(expected: &ExpectedValue) -> ExpectedValue {
    match expected {
        ExpectedValue::Absent => ExpectedValue::Absent,
        ExpectedValue::Exact(value) => ExpectedValue::Exact(value.clone()),
    }
}
fn copy_mutation(mutation: &Mutation) -> Mutation {
    match mutation {
        Mutation::Put { address, value } => Mutation::Put {
            address: address.clone(),
            value: value.clone(),
        },
        Mutation::Delete(address) => Mutation::Delete(address.clone()),
        Mutation::DeleteRange {
            namespace,
            prefix,
            exact_key_length,
        } => Mutation::DeleteRange {
            namespace: *namespace,
            prefix: prefix.clone(),
            exact_key_length: *exact_key_length,
        },
    }
}
/// The same predicates and mutations under a FRESH attempt of `store`'s writer.
fn same_bytes_fresh_attempt(store: &CoreStore, candidate: &PreparedCandidate) -> PreparedCandidate {
    let body = candidate.candidate();
    prepared(
        store,
        body.predicates
            .iter()
            .map(|predicate| Predicate {
                address: predicate.address.clone(),
                expected: copy_expected(&predicate.expected),
            })
            .collect(),
        body.mutations.iter().map(copy_mutation).collect(),
    )
}

/// The money part of one tick: its mutations and the node's own totals once it lands.
type MoneyPart = (
    Vec<Mutation>,
    BTreeMap<UsageCell, i128>,
    BTreeMap<MeterCell, i128>,
);

/// One tick's candidate and what this node holds once it is known to have landed.
struct Batch {
    candidate: PreparedCandidate,
    node: u64,
    /// The head row before (absent on a node's first tick).
    previous: Option<Vec<u8>>,
    /// The head row this batch stages: node + count + journal sequence + chain hash.
    target: Vec<u8>,
    lines: Vec<Address>,
    usage: BTreeMap<UsageCell, i128>,
    meters: BTreeMap<MeterCell, i128>,
}

/// A node's cold-path flusher, as MONEY-COLD-PATH-BUILD §3 specifies it (B3's job): its own
/// committed totals, its journal, one candidate per tick.
struct Flusher {
    store: Arc<CoreStore>,
    node: u64,
    usage: BTreeMap<UsageCell, i128>,
    meters: BTreeMap<MeterCell, i128>,
}
impl Flusher {
    fn new(store: Arc<CoreStore>, node: u64) -> Self {
        Self {
            store,
            node,
            usage: BTreeMap::new(),
            meters: BTreeMap::new(),
        }
    }

    /// THE MONEY PART B3 was given (`money_part(node, &MoneyBatch, &own_previous_totals) ->
    /// Vec<Mutation>`), over PN's own-row writer: this node's absolute totals, blind Puts, no
    /// predicate. Re-point at B3's function at the join.
    fn money_part(&self, usage: &[(UsageCell, i128)], meters: &[(MeterCell, i128)]) -> MoneyPart {
        let usage = node_cell_puts(
            self.node,
            usage.iter().map(|(cell, delta)| (cell, *delta)),
            &self.usage,
        )
        .expect("the node's own usage rows");
        let meters = node_cell_puts(
            self.node,
            meters.iter().map(|(cell, delta)| (cell, *delta)),
            &self.meters,
        )
        .expect("the node's own metering rows");
        let mut mutations = usage.mutations;
        mutations.extend(meters.mutations);
        let mut usage_totals = self.usage.clone();
        usage_totals.extend(usage.totals);
        let mut meter_totals = self.meters.clone();
        meter_totals.extend(meters.totals);
        (mutations, usage_totals, meter_totals)
    }

    /// Seal `LINES_PER_TICK` lines after the node's committed head and build the ONE candidate:
    /// `H` Exact(previous) (the journal's own predicate), `O` Exact(owner) or Absent, every `R`
    /// row Absent -> Put, `O` Put on the first tick, `H` Put, and the money part. Two calls over
    /// the same committed head build the same bytes under two attempt ids (two flusher tasks).
    async fn prepare(
        &self,
        tick: u64,
        usage: &[(UsageCell, i128)],
        meters: &[(MeterCell, i128)],
    ) -> Batch {
        let seal = crate::seal::lend();
        let journal = StoreJournal::new(&self.store, self.node).expect("the node's journal");
        let proof = journal
            .replay()
            .await
            .expect("the journal replays")
            .read_through()
            .await
            .expect("the committed prefix verifies");
        let entries: Vec<Entry> = (0..LINES_PER_TICK)
            .map(|line| {
                Entry::new(
                    RecordClass::Transaction,
                    format!("widget unit {tick}.{line} on node {}", self.node).into_bytes(),
                )
            })
            .collect();
        let records = journal
            .seal_run(&proof, &entries)
            .expect("this writer seals the node's next lines");
        let head = journal
            .selected_head_predicate(&proof)
            .expect("the head predicate");
        assert_eq!(
            head.address,
            journal_address(self.node, b'H', 0),
            "the hand-built layout is the journal's own"
        );
        let previous = match &head.expected {
            ExpectedValue::Exact(bytes) => Some(bytes.expose(&seal).clone()),
            ExpectedValue::Absent => None,
        };
        // A node's journal starts empty and is never cut here: ordinal == sequence.
        let first = proof.sequence();
        let owner = proof.owner_identity();
        let mut predicates = vec![
            head,
            Predicate {
                address: journal_address(self.node, b'O', 0),
                expected: owner.map_or(ExpectedValue::Absent, |(epoch, writer)| {
                    ExpectedValue::Exact(Secret::new(owner_bytes(epoch, writer)))
                }),
            },
        ];
        let mut mutations = Vec::new();
        let mut lines = Vec::new();
        for (ordinal, record) in (first + 1..).zip(&records) {
            let address = journal_address(self.node, b'R', ordinal);
            predicates.push(Predicate {
                address: address.clone(),
                expected: ExpectedValue::Absent,
            });
            mutations.push(Mutation::Put {
                address: address.clone(),
                value: Secret::new(record.body.clone()),
            });
            lines.push(address);
        }
        if owner.is_none() {
            let authority = self.store.authority().expect("the writer's authority");
            mutations.push(Mutation::Put {
                address: journal_address(self.node, b'O', 0),
                value: Secret::new(owner_bytes(authority.writer_epoch, authority.writer)),
            });
        }
        let last = JournalRecord::decode(&records.last().expect("one line at least").body)
            .expect("a sealed line decodes");
        let target = head_bytes(first + LINES_PER_TICK, last.node_seq, last.hash);
        mutations.push(Mutation::Put {
            address: journal_address(self.node, b'H', 0),
            value: Secret::new(target.clone()),
        });
        let (money, usage, meters) = self.money_part(usage, meters);
        mutations.extend(money);
        Batch {
            candidate: prepared(&self.store, predicates, mutations),
            node: self.node,
            previous,
            target,
            lines,
            usage,
            meters,
        }
    }

    /// The batch is known to have landed: its totals are this node's committed totals.
    fn adopt(&mut self, batch: &Batch) {
        self.usage = batch.usage.clone();
        self.meters = batch.meters.clone();
    }
}

async fn commit(store: &CoreStore, batch: &Batch) -> SubmitResult {
    store
        .submit(batch.candidate.clone())
        .await
        .expect("the facade admits the batch")
        .result
}
fn pending(batch: &Batch) -> PendingId {
    PendingId(batch.candidate.candidate().id.operation)
}
fn applied(result: &SubmitResult) -> bool {
    matches!(result, SubmitResult::Decided(decision) if matches!(**decision, Decision::Applied(_)))
}
fn conflicted(result: &SubmitResult) -> bool {
    matches!(result, SubmitResult::Decided(decision) if matches!(**decision, Decision::ConditionConflict))
}

async fn read_row(store: &CoreStore, address: Address) -> Option<Vec<u8>> {
    let answer = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses: vec![address],
            time: None,
        }))
        .await
        .expect("a store read");
    let ReadResult::Values { mut values, .. } = answer else {
        panic!("the store answered no values");
    };
    let seal = crate::seal::lend();
    values
        .pop()
        .flatten()
        .map(|value| value.expose(&seal).clone())
}

#[derive(Debug, PartialEq, Eq)]
enum Landed {
    Yes,
    No,
}
/// THE RESOLUTION RULE for a send whose own answer proves nothing (a definite conflict, a fenced
/// or reconciled send, an answer that died): read `H`. The head this batch staged = landed; the
/// previous head = not landed; anything else is refused and paged (here: a failed test).
async fn landed(store: &CoreStore, batch: &Batch) -> Landed {
    let head = read_row(store, journal_address(batch.node, b'H', 0)).await;
    if head.as_ref() == Some(&batch.target) {
        Landed::Yes
    } else if head == batch.previous {
        Landed::No
    } else {
        panic!(
            "node {}'s head is neither the batch's target nor its previous head",
            batch.node
        )
    }
}

/// The committed journal of `node` verifies end to end and ends at `head` lines.
async fn verified_lines(store: &CoreStore, node: u64) -> u64 {
    StoreJournal::new(store, node)
        .expect("the node's journal")
        .replay()
        .await
        .expect("the journal replays")
        .read_through()
        .await
        .expect("every committed line verifies")
        .sequence()
}

/// What any reader sums, through THE ONE reader (C2 `read_ledger_cell`): every node's usage rows
/// and every node's correction rows of the bucket-window (no frozen base here), the plain view
/// over all eras (a credit lands on its dated cohort; the fleet total does not care which).
async fn fleet(store: &CoreStore) -> BTreeMap<UsageCell, i128> {
    let cell = read_ledger_cell(store, BUCKET, WINDOW)
        .await
        .expect("the bucket reads");
    assert!(
        cell.reading().expect("the bucket sums").deficits.is_empty(),
        "no total reads below zero"
    );
    let mut plain: BTreeMap<UsageCell, i128> = BTreeMap::new();
    for (mut cell, total) in cell.node_sums().expect("the rows sum") {
        cell.era = String::new();
        *plain.entry(cell).or_default() += total;
    }
    plain.retain(|_, total| *total != 0);
    plain
}
async fn fleet_widgets(store: &CoreStore) -> i128 {
    fleet(store).await.get(&widget_cell()).copied().unwrap_or(0)
}

// --- Corrections: C1's candidate over C2's correction rows (receipt in the same candidate) ------

const ADMIN_KEY: &str = "key-widgets";
/// The corrected epoch: fixed, so a retried admin action names the same intent.
const EPOCH_MS: u64 = WINDOW * 1_000;

/// The receipt's partition of `op` (the namespace a fault is armed on).
fn receipt_namespace(op: [u8; 16]) -> NamespaceId {
    NamespaceId(
        receipt_row_address(OpId(op))
            .expect("a receipt address")
            .namespace,
    )
}

/// The key and the day's metering every correction needs, once per store.
async fn ensure_admin(store: &CoreStore) {
    let at = key_address(ADMIN_KEY).expect("a key address");
    if read_row(store, at).await.is_some() {
        return;
    }
    let key = VirtualKey {
        id: ADMIN_KEY.into(),
        generation_hash: format!("h:{ADMIN_KEY}"),
        name: ADMIN_KEY.into(),
        enabled: true,
        revision: 1,
        ..Default::default()
    };
    store
        .identity()
        .put_key(&key)
        .await
        .expect("the key persists");
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: ADMIN_KEY.into(),
            bucket: metering_bucket(EPOCH_MS / 1_000),
            lane: widget_cell().lane,
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: 0,
            usage_units: BTreeMap::from([("widgets".to_owned(), 100 * WIDGET)]),
        })
        .await
        .expect("the day's metering");
}

fn widget_change(micros: i128) -> BTreeMap<String, Count> {
    BTreeMap::from([("widgets".to_owned(), Count::from_micros(micros))])
}
fn admin_adjustment(changes: &BTreeMap<String, Count>) -> Adjustment<'_, Count> {
    Adjustment {
        key_id: ADMIN_KEY,
        set: "",
        lane: "widget-lane",
        entry_era: 0,
        entry_id: None,
        rate_card_epoch_ms: EPOCH_MS,
        delta: changes,
        now: crate::store::now(),
    }
}
fn targets() -> Vec<(String, u64)> {
    vec![(BUCKET.to_owned(), WINDOW)]
}

/// The store candidate C1 plans over C2's correction rows, unsent: receipt(op) `Absent`, every
/// row it read as a predicate, the correcting node's own CORRECTION row moved by `micros` (never
/// its usage row: the batch writes that one), the audit rows and the receipt.
async fn correction(
    store: &Arc<CoreStore>,
    node: u64,
    op: [u8; 16],
    micros: i128,
) -> PreparedCandidate {
    ensure_admin(store).await;
    let cells = NodeCorrectionCells::new(store.clone(), node);
    let changes = widget_change(micros);
    let candidate = plan_correction(
        &cells,
        OpId(op),
        &admin_adjustment(&changes),
        &targets(),
        None,
    )
    .await
    .expect("the correction reads")
    .expect("the correction plans");
    cells
        .prepared(&candidate)
        .expect("the candidate encodes")
        .expect("one observation")
}

#[derive(Debug, PartialEq, Eq)]
enum Corrected {
    Applied,
    /// The receipt holds this very intent: done before, nothing written now.
    AlreadyApplied,
    /// The receipt holds another intent under this id: refused, nothing written.
    Refused,
}
/// The admin verb as SW wires it: C1's `apply_correction_candidate` over C2's correction rows.
async fn correct(store: &Arc<CoreStore>, node: u64, op: [u8; 16], micros: i128) -> Corrected {
    ensure_admin(store).await;
    let cells = NodeCorrectionCells::new(store.clone(), node);
    let changes = widget_change(micros);
    let outcome = apply_correction_candidate(
        &cells,
        OpId(op),
        &admin_adjustment(&changes),
        &targets(),
        None,
        crate::store::now_ms(),
    )
    .await;
    match outcome {
        Ok(Ok(CorrectionOutcome::Applied(_))) => Corrected::Applied,
        Ok(Ok(CorrectionOutcome::AlreadyApplied)) => Corrected::AlreadyApplied,
        Err(error) if error.0 == OTHER_INTENT => Corrected::Refused,
        other => panic!("a correction did not settle: {other:?}"),
    }
}

// --- (a) the batch re-driven after an uncertain commit: the store-level Created vs Existing -----

/// The designer's store-level test: what the STORE answers when (1) this process's batch first
/// crosses, (2) the same attempt is re-driven after its reply was lost, (3) the same bytes are
/// sent under a fresh attempt while an identical head is already stored, (4) the very candidate
/// is sent again after its attempt resolved, (5) another process sends the identical bytes.
/// Only (1) and (2) answer `Applied`, and (2) applies nothing; (3)-(5) are evaluated and conflict,
/// and `H` then reads exactly the head this process staged. GREEN on the base.
#[tokio::test]
async fn a_batch_answers_applied_only_to_its_own_attempt_and_a_redrive_replays_without_applying() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let mut node = Flusher::new(store.clone(), 1);
    let journal = journal_namespace(1);

    // (1) The first crossing applies; its reply is lost.
    let batch = node.prepare(1, &tick(3 * WIDGET / 2), &[]).await;
    faulty.arm(journal, Fault::ApplyLoseReply);
    let first = commit(&store, &batch).await;
    assert!(
        matches!(first, SubmitResult::Uncertain),
        "in doubt: {first:?}"
    );
    assert_eq!(
        faulty.crossings(journal),
        [Seen::Applied],
        "the store applied it"
    );
    let rows = faulty.rows();
    let generations = (
        faulty.generation(journal),
        faulty.generation(usage_partition()),
    );

    // (2) The retained attempt re-driven: the store replays its recorded verdict.
    let redriven = store
        .retry(pending(&batch))
        .await
        .expect("the attempt is retained")
        .result;
    assert!(
        applied(&redriven),
        "the re-drive answers Applied: {redriven:?}"
    );
    assert_eq!(faulty.crossings(journal), [Seen::Applied, Seen::Applied]);
    assert_eq!(faulty.rows(), rows, "the replay changed no row");
    assert_eq!(
        (
            faulty.generation(journal),
            faulty.generation(usage_partition())
        ),
        generations,
        "no namespace moved: the replay applied nothing a second time (CREATED, once)"
    );
    node.adopt(&batch);

    // (3) An identical head is already stored: the same bytes under a fresh attempt are evaluated.
    let fresh = same_bytes_fresh_attempt(&store, &batch.candidate);
    let result = store.submit(fresh).await.expect("admitted").result;
    assert!(conflicted(&result), "a fresh attempt conflicts: {result:?}");
    assert_eq!(faulty.crossings(journal).last(), Some(&Seen::Conflict));
    assert_eq!(
        landed(&store, &batch).await,
        Landed::Yes,
        "EXISTING: H is ours"
    );

    // (4) The very candidate again, after its attempt resolved: a new slot sequence, evaluated.
    let resent = commit(&store, &batch).await;
    assert!(
        conflicted(&resent),
        "a resolved attempt is never replayed: {resent:?}"
    );

    // (5) Another process (a fresh writer) sending the identical bytes for node 1.
    let other = process(&faulty).await;
    let forged = same_bytes_fresh_attempt(&other, &batch.candidate);
    let result = other.submit(forged).await.expect("admitted").result;
    assert!(
        conflicted(&result),
        "another writer's identical bytes conflict: {result:?}"
    );

    assert_eq!(
        (
            faulty.generation(journal),
            faulty.generation(usage_partition())
        ),
        generations,
        "nothing of node 1 or its money was applied after (1)"
    );
    assert_eq!(verified_lines(&store, 1).await, LINES_PER_TICK);
    assert_eq!(
        fleet(&store).await,
        totals(3 * WIDGET / 2, 1),
        "billed once"
    );
    assert_eq!(node.usage, totals(3 * WIDGET / 2, 1));
}

/// (a) rebuilt after an in-doubt send: ruling 4 allows a rebuilt candidate (new attempt id, same
/// line bytes) only after `H` was read unchanged. The in-flight original and the rebuild both
/// predicate the same `H`, so whichever reaches the store first is the only one that applies.
/// GREEN on the base.
#[tokio::test]
async fn a_rebuilt_batch_and_its_in_doubt_original_never_both_land() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let mut node = Flusher::new(store.clone(), 1);
    let journal = journal_namespace(1);

    // The rebuild reaches the store first.
    let original = node.prepare(1, &tick(4 * WIDGET), &[]).await;
    faulty.arm(journal, Fault::Hold);
    let (late, rebuilt) = tokio::join!(commit(&store, &original), async {
        faulty.entered.notified().await;
        assert_eq!(landed(&store, &original).await, Landed::No, "H unchanged");
        let rebuilt = node.prepare(1, &tick(4 * WIDGET), &[]).await;
        assert_eq!(rebuilt.target, original.target, "same line bytes");
        assert_ne!(
            rebuilt.candidate.candidate().id.operation,
            original.candidate.candidate().id.operation,
            "a new attempt id"
        );
        assert!(applied(&commit(&store, &rebuilt).await));
        faulty.release.notify_one();
        rebuilt
    });
    assert!(
        conflicted(&late),
        "the original arrives second and applies nothing: {late:?}"
    );
    node.adopt(&rebuilt);
    assert_eq!(fleet(&store).await, totals(4 * WIDGET, 1));

    // The original reaches the store first: the rebuild conflicts and reads H = its own target.
    let original = node.prepare(2, &tick(WIDGET), &[]).await;
    faulty.arm(journal, Fault::Hold);
    let (first, rebuilt) = tokio::join!(commit(&store, &original), async {
        faulty.entered.notified().await;
        assert_eq!(landed(&store, &original).await, Landed::No, "H unchanged");
        let rebuilt = node.prepare(2, &tick(WIDGET), &[]).await;
        faulty.release.notify_one();
        rebuilt
    });
    assert!(applied(&first));
    let second = commit(&store, &rebuilt).await;
    assert!(conflicted(&second), "{second:?}");
    assert_eq!(
        landed(&store, &rebuilt).await,
        Landed::Yes,
        "EXISTING: adopted"
    );
    node.adopt(&rebuilt);
    assert_eq!(verified_lines(&store, 1).await, 2 * LINES_PER_TICK);
    assert_eq!(
        fleet(&store).await,
        totals(5 * WIDGET, 2),
        "each tick billed once"
    );
    assert_eq!(node.usage, totals(5 * WIDGET, 2));
}

// --- (b) two flusher tasks of one process over the same sealed range --------------------------

/// The designer's still-missing test: two flusher tasks (a tick and a shutdown drain, or a
/// restart race inside one process) build the SAME candidate over the same sealed range and
/// commit concurrently. Exactly one applies; the other conflicts, reads `H` = its own target and
/// adopts; the money lands once. GREEN on the base.
#[tokio::test]
async fn two_concurrent_flushers_over_one_sealed_range_bill_once() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let mut node = Flusher::new(store.clone(), 1);
    let journal = journal_namespace(1);
    let first = node
        .prepare(1, &tick(WIDGET), &[(metered_cell(), WIDGET)])
        .await;
    assert!(applied(&commit(&store, &first).await));
    node.adopt(&first);
    let money = faulty.generation(usage_partition());

    let tick_task = node
        .prepare(2, &tick(2 * WIDGET), &[(metered_cell(), 2 * WIDGET)])
        .await;
    let drain_task = node
        .prepare(2, &tick(2 * WIDGET), &[(metered_cell(), 2 * WIDGET)])
        .await;
    assert_eq!(tick_task.target, drain_task.target, "one sealed range");
    faulty.arm(journal, Fault::Hold);
    let (held, other) = tokio::join!(commit(&store, &tick_task), async {
        faulty.entered.notified().await;
        let other = commit(&store, &drain_task).await;
        faulty.release.notify_one();
        other
    });
    assert!(applied(&other), "the drain's send applies: {other:?}");
    assert!(conflicted(&held), "the tick's send conflicts: {held:?}");
    assert_eq!(
        faulty.crossings(journal),
        [Seen::Applied, Seen::Applied, Seen::Conflict],
        "the store evaluated both and applied one"
    );
    assert_eq!(
        landed(&store, &tick_task).await,
        Landed::Yes,
        "the loser adopts"
    );
    node.adopt(&tick_task);
    assert_eq!(
        faulty.generation(usage_partition()),
        money + 1,
        "the money rows moved once"
    );
    assert_eq!(fleet(&store).await, totals(3 * WIDGET, 2));
    let metered = read_metering(&store, DAY)
        .await
        .expect("the day reads")
        .sum()
        .expect("the day sums");
    assert_eq!(metered.get(&metered_cell()), Some(&(3 * WIDGET)));

    // The adopted totals are the committed ones: the next tick builds on them exactly.
    let third = node.prepare(3, &tick(WIDGET), &[]).await;
    assert!(applied(&commit(&store, &third).await));
    assert_eq!(fleet(&store).await, totals(4 * WIDGET, 3));
    assert_eq!(verified_lines(&store, 1).await, 3 * LINES_PER_TICK);
}

// --- (c) a zombie: an earlier incarnation still running ----------------------------------------

/// A process restarted on the same host is a NEW writer and takes a NEW node: nothing of its
/// predecessor's identity it could commit under survives, and it cannot extend the predecessor's
/// journal (the designer's binding item 3: the journal sequence a head names is never reused).
/// GREEN on the base.
#[tokio::test]
async fn a_restarted_process_takes_a_fresh_node_and_can_never_move_the_old_head() {
    let faulty = Faulty::new();
    let earlier = process(&faulty).await;
    let old = Arc::new(BootIdentity::new(earlier.clone()).expect("registry"))
        .take_node("widget-host")
        .await
        .expect("node taken")
        .id;
    let mut node = Flusher::new(earlier.clone(), old);
    let batch = node.prepare(1, &tick(WIDGET), &[]).await;
    assert!(applied(&commit(&earlier, &batch).await));
    node.adopt(&batch);

    let later = process(&faulty).await;
    let (a, b) = (
        earlier.authority().expect("authority"),
        later.authority().expect("authority"),
    );
    assert_ne!(
        a.writer, b.writer,
        "every process start registers a fresh writer"
    );
    let new = Arc::new(BootIdentity::new(later.clone()).expect("registry"))
        .take_node("widget-host")
        .await
        .expect("node taken")
        .id;
    assert_ne!(old, new, "the same host takes a fresh node id");

    let journal = StoreJournal::new(&later, old).expect("the old node's journal");
    let proof = journal
        .replay()
        .await
        .expect("replays")
        .read_through()
        .await
        .expect("verifies");
    assert!(
        journal
            .seal_run(
                &proof,
                &[Entry::new(RecordClass::Transaction, b"x".to_vec())]
            )
            .is_err(),
        "the old node's owner row names the earlier writer: the later one cannot seal after it"
    );
    assert_eq!(fleet(&later).await, totals(WIDGET, 1));
}

/// A zombie (the earlier incarnation) holds an unacknowledged batch; the new incarnation takes
/// it over (production: `PredecessorFence` once the lease lapses) and ticks; the zombie's batch
/// then reaches the store and is FENCED: nothing of it lands, the new incarnation's totals are
/// exact. GREEN on the base.
#[tokio::test]
async fn a_zombie_batch_arriving_after_the_takeover_is_fenced_and_lands_nothing() {
    let faulty = Faulty::new();
    let zombie = process(&faulty).await;
    let mut old = Flusher::new(zombie.clone(), 1);
    let first = old.prepare(1, &tick(WIDGET), &[]).await;
    assert!(applied(&commit(&zombie, &first).await));
    old.adopt(&first);

    let unacknowledged = old.prepare(2, &tick(7 * WIDGET), &[]).await;
    faulty.arm(journal_namespace(1), Fault::Hold);
    let (late, after) = tokio::join!(commit(&zombie, &unacknowledged), async {
        faulty.entered.notified().await;
        let successor = process(&faulty).await;
        crate::writer_takeover::take_over(&successor, zombie.authority().expect("authority"))
            .await
            .expect("the successor fences the zombie");
        assert_eq!(fleet(&successor).await, totals(WIDGET, 1), "hydrate");
        let mut new = Flusher::new(successor.clone(), 2);
        let batch = new.prepare(1, &tick(2 * WIDGET), &[]).await;
        assert!(applied(&commit(&successor, &batch).await));
        new.adopt(&batch);
        faulty.release.notify_one();
        (successor, new)
    });
    let (successor, new) = after;
    assert!(
        matches!(late, SubmitResult::NoEffect(Failure::Refused)),
        "the zombie's batch is refused: {late:?}"
    );
    assert_eq!(
        faulty.crossings(journal_namespace(1)).last(),
        Some(&Seen::Fenced)
    );
    assert_eq!(landed(&successor, &unacknowledged).await, Landed::No);
    for line in &unacknowledged.lines {
        assert_eq!(
            read_row(&successor, line.clone()).await,
            None,
            "no line of it"
        );
    }
    assert_eq!(verified_lines(&successor, 1).await, LINES_PER_TICK);
    let rows = read_bucket(&successor, BUCKET, WINDOW)
        .await
        .expect("reads");
    assert_eq!(rows.own(1), totals(WIDGET, 1), "no money of it");
    assert_eq!(rows.own(2), new.usage);
    assert_eq!(fleet(&successor).await, totals(3 * WIDGET, 2));
}

/// The mirror: the zombie's batch landed BEFORE the new incarnation's first tick. The new
/// incarnation hydrates it (summing every node's rows) and counts it once; its own rows start
/// empty and carry only its own spend. GREEN on the base.
#[tokio::test]
async fn a_zombie_batch_that_landed_before_the_first_tick_is_counted_once_after_hydrate() {
    let faulty = Faulty::new();
    let zombie = process(&faulty).await;
    let mut old = Flusher::new(zombie.clone(), 1);
    for (at, widgets) in [(1, WIDGET), (2, 7 * WIDGET)] {
        let batch = old.prepare(at, &tick(widgets), &[]).await;
        assert!(applied(&commit(&zombie, &batch).await));
        old.adopt(&batch);
    }
    let successor = process(&faulty).await;
    crate::writer_takeover::take_over(&successor, zombie.authority().expect("authority"))
        .await
        .expect("takeover");
    let hydrated = read_bucket(&successor, BUCKET, WINDOW)
        .await
        .expect("reads");
    assert_eq!(hydrated.sum().expect("sums"), totals(8 * WIDGET, 2));
    assert!(hydrated.own(2).is_empty(), "a fresh node owns nothing yet");
    let new = Flusher::new(successor.clone(), 2);
    let batch = new.prepare(1, &tick(WIDGET), &[]).await;
    assert!(applied(&commit(&successor, &batch).await));
    assert_eq!(fleet(&successor).await, totals(9 * WIDGET, 3));
}

/// Without a takeover (both incarnations live: the predecessor's lease has not lapsed), a late
/// zombie batch is NOT refused, and it must not be: it carries only the zombie's own accrual,
/// which nobody else holds, into the zombie's own rows. It lands once, beside the new
/// incarnation's spend, never doubled. GREEN on the base.
#[tokio::test]
async fn an_unfenced_late_zombie_batch_lands_only_its_own_spend_once() {
    let faulty = Faulty::new();
    let zombie = process(&faulty).await;
    let mut old = Flusher::new(zombie.clone(), 1);
    let first = old.prepare(1, &tick(WIDGET), &[]).await;
    assert!(applied(&commit(&zombie, &first).await));
    old.adopt(&first);
    let late = old.prepare(2, &tick(7 * WIDGET), &[]).await;
    faulty.arm(journal_namespace(1), Fault::Hold);
    let (result, successor) = tokio::join!(commit(&zombie, &late), async {
        faulty.entered.notified().await;
        let successor = process(&faulty).await;
        let new = Flusher::new(successor.clone(), 2);
        let batch = new.prepare(1, &tick(2 * WIDGET), &[]).await;
        assert!(applied(&commit(&successor, &batch).await));
        faulty.release.notify_one();
        successor
    });
    // Registration alone is read to leave the predecessor admitted (same writer epoch, a new
    // writer id); should a store fence it at the successor's start instead, the late batch is
    // refused whole. Either way it is never doubled.
    let zombie_landed = applied(&result);
    assert!(
        zombie_landed || matches!(result, SubmitResult::NoEffect(Failure::Refused)),
        "the late batch applies once or is refused whole: {result:?}"
    );
    let rows = read_bucket(&successor, BUCKET, WINDOW)
        .await
        .expect("reads");
    let (zombie, ticks) = if zombie_landed {
        (8 * WIDGET, 2)
    } else {
        (WIDGET, 1)
    };
    assert_eq!(rows.own(1), totals(zombie, ticks));
    assert_eq!(rows.own(2), totals(2 * WIDGET, 1));
    assert_eq!(
        fleet(&successor).await,
        totals(zombie + 2 * WIDGET, ticks + 1)
    );
}

// --- (d) a node taken over while it holds an unacknowledged batch ------------------------------

/// The fenced writer's in-doubt batch is refused WHOLE when it is re-driven after the takeover:
/// no line and no money. If it had in fact landed before the takeover, the re-drive changes
/// nothing and `H` shows it landed once. GREEN on the base.
#[tokio::test]
async fn a_takeover_refuses_the_fenced_writers_retained_batch_whole() {
    for fault in [Fault::LoseBeforeWrite, Fault::ApplyLoseReply] {
        let faulty = Faulty::new();
        let fenced = process(&faulty).await;
        let mut node = Flusher::new(fenced.clone(), 1);
        let first = node.prepare(1, &tick(WIDGET), &[]).await;
        assert!(applied(&commit(&fenced, &first).await));
        node.adopt(&first);
        let batch = node
            .prepare(2, &tick(5 * WIDGET), &[(metered_cell(), WIDGET)])
            .await;
        faulty.arm(journal_namespace(1), fault);
        assert!(matches!(
            commit(&fenced, &batch).await,
            SubmitResult::Uncertain
        ));

        let successor = process(&faulty).await;
        crate::writer_takeover::take_over(&successor, fenced.authority().expect("authority"))
            .await
            .expect("takeover");
        let rows = faulty.rows();
        let redriven = fenced
            .retry(pending(&batch))
            .await
            .expect("retained")
            .result;
        assert!(
            matches!(redriven, SubmitResult::Reconcile) || applied(&redriven),
            "{fault:?}: the re-drive is fenced (in doubt: reconcile) or replays: {redriven:?}"
        );
        assert_eq!(
            faulty.rows(),
            rows,
            "{fault:?}: the re-drive changed nothing"
        );
        let metered = read_metering(&successor, DAY)
            .await
            .expect("reads")
            .sum()
            .expect("sums");
        if fault == Fault::LoseBeforeWrite {
            assert_eq!(landed(&successor, &batch).await, Landed::No);
            assert_eq!(fleet(&successor).await, totals(WIDGET, 1), "no money");
            assert_eq!(metered.get(&metered_cell()), None, "no metering");
            assert_eq!(
                verified_lines(&successor, 1).await,
                LINES_PER_TICK,
                "no line"
            );
        } else {
            assert_eq!(landed(&successor, &batch).await, Landed::Yes);
            assert_eq!(fleet(&successor).await, totals(6 * WIDGET, 2), "once");
            assert_eq!(metered.get(&metered_cell()), Some(&WIDGET));
            assert_eq!(verified_lines(&successor, 1).await, 2 * LINES_PER_TICK);
        }
    }
}

// --- lost ack, process death, restart ----------------------------------------------------------

/// The reply is lost (or never comes, or the send died before the store) and the process dies:
/// the retained attempt and the in-memory deltas die with it, so NOTHING is resent; the restart
/// is a fresh node, hydrates what was committed (once) and loses at most the in-doubt interval.
/// GREEN on the base.
#[tokio::test]
async fn a_lost_ack_then_death_then_restart_resends_nothing_and_doubles_nothing() {
    for fault in [
        Fault::ApplyLoseReply,
        Fault::ApplyNeverAnswer,
        Fault::LoseBeforeWrite,
    ] {
        let faulty = Faulty::new();
        let dying = process(&faulty).await;
        let mut node = Flusher::new(dying.clone(), 1);
        let first = node.prepare(1, &tick(WIDGET), &[]).await;
        assert!(applied(&commit(&dying, &first).await));
        node.adopt(&first);
        let batch = node.prepare(2, &tick(3 * WIDGET), &[]).await;
        faulty.arm(journal_namespace(1), fault);
        if fault == Fault::ApplyNeverAnswer {
            let unanswered =
                tokio::time::timeout(Duration::from_millis(200), commit(&dying, &batch)).await;
            assert!(unanswered.is_err(), "the reply never comes");
        } else {
            assert!(matches!(
                commit(&dying, &batch).await,
                SubmitResult::Uncertain
            ));
        }
        let landed_before_death = fault != Fault::LoseBeforeWrite;
        drop(node);
        drop(dying);
        let crossings = faulty.crossings(journal_namespace(1)).len();

        let restarted = process(&faulty).await;
        let committed = if landed_before_death { 4 } else { 1 };
        let ticks = if landed_before_death { 2 } else { 1 };
        assert_eq!(
            fleet(&restarted).await,
            totals(committed * WIDGET, ticks),
            "{fault:?}: hydrate sees what was committed, once"
        );
        let before = read_bucket(&restarted, BUCKET, WINDOW)
            .await
            .expect("reads")
            .own(1);
        let new = Flusher::new(restarted.clone(), 2);
        let batch = new.prepare(1, &tick(WIDGET), &[]).await;
        assert!(applied(&commit(&restarted, &batch).await));
        assert_eq!(
            faulty.crossings(journal_namespace(1)).len(),
            crossings,
            "{fault:?}: nothing of node 1 was ever sent again"
        );
        let after = read_bucket(&restarted, BUCKET, WINDOW)
            .await
            .expect("reads");
        assert_eq!(after.own(1), before, "{fault:?}: node 1's rows are final");
        assert_eq!(
            fleet(&restarted).await,
            totals((committed + 1) * WIDGET, ticks + 1),
            "{fault:?}: nothing committed is lost or doubled"
        );
    }
}

// --- (e) operator operations: a correction under its action id ---------------------------------

/// A correction (C1: op id from the admin action id, receipt `Absent` in the same candidate as
/// its effect) retried after a lost ack, after a crash, and sent concurrently by two admin
/// requests with the same action id: applied ONCE each time, through C1's candidate over C2's
/// correction rows (the raw sends are its unsent candidate, `plan_correction` + `prepared`).
#[tokio::test]
async fn a_correction_retried_after_a_lost_ack_a_crash_or_concurrently_applies_once() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let mut node = Flusher::new(store.clone(), 1);
    let batch = node.prepare(1, &tick(10 * WIDGET), &[]).await;
    assert!(applied(&commit(&store, &batch).await));
    node.adopt(&batch);
    // The admin requests are served by node 7, which has no batch in flight (the same-node case is
    // `a_redriven_batch_never_erases_a_correction_written_to_the_same_node_row`).

    // After a lost ack: the retained attempt re-driven replays; the admin retry finds the receipt.
    let lost = [0x11; 16];
    faulty.arm(receipt_namespace(lost), Fault::ApplyLoseReply);
    let candidate = correction(&store, 7, lost, 3 * WIDGET).await;
    let id = PendingId(candidate.candidate().id.operation);
    let first = store.submit(candidate).await.expect("admitted").result;
    assert!(matches!(first, SubmitResult::Uncertain), "{first:?}");
    let redriven = store.retry(id).await.expect("retained").result;
    assert!(applied(&redriven), "{redriven:?}");
    assert_eq!(
        faulty.crossings(receipt_namespace(lost)),
        [Seen::Applied, Seen::Applied]
    );
    assert_eq!(
        correct(&store, 7, lost, 3 * WIDGET).await,
        Corrected::AlreadyApplied
    );
    assert_eq!(fleet_widgets(&store).await, 13 * WIDGET);

    // After a crash: the admin process applies, loses the reply and dies; the retry is served by
    // a restarted process (a fresh node) and finds the receipt.
    let crashed = [0x22; 16];
    let admin = process(&faulty).await;
    faulty.arm(receipt_namespace(crashed), Fault::ApplyLoseReply);
    let candidate = correction(&admin, 8, crashed, 2 * WIDGET).await;
    let first = admin.submit(candidate).await.expect("admitted").result;
    assert!(matches!(first, SubmitResult::Uncertain));
    drop(admin);
    let restarted = process(&faulty).await;
    assert_eq!(
        correct(&restarted, 9, crashed, 2 * WIDGET).await,
        Corrected::AlreadyApplied
    );
    assert!(
        read_ledger_cell(&restarted, BUCKET, WINDOW)
            .await
            .expect("reads")
            .own_corrections(9)
            .is_empty(),
        "the retry wrote nothing"
    );
    assert_eq!(fleet_widgets(&store).await, 15 * WIDGET);

    // Concurrently: two admin requests with one action id, both read the receipt absent and both
    // build a candidate; one applies, the other conflicts and then finds the receipt.
    let twice = [0x33; 16];
    let one = correction(&store, 7, twice, 4 * WIDGET).await;
    let two = correction(&restarted, 9, twice, 4 * WIDGET).await;
    assert!(applied(&store.submit(one).await.expect("admitted").result));
    let second = restarted.submit(two).await.expect("admitted").result;
    assert!(conflicted(&second), "{second:?}");
    assert_eq!(
        correct(&restarted, 9, twice, 4 * WIDGET).await,
        Corrected::AlreadyApplied
    );
    assert_eq!(
        fleet_widgets(&store).await,
        19 * WIDGET,
        "each correction once"
    );
}

/// Two corrections with different ids both apply; a reused id with another effect is refused and
/// writes nothing. GREEN on the base.
#[tokio::test]
async fn two_corrections_with_different_ids_both_apply_and_a_reused_id_is_refused() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let (first, second) = ([0x44; 16], [0x55; 16]);
    assert_eq!(correct(&store, 7, first, WIDGET).await, Corrected::Applied);
    assert_eq!(correct(&store, 7, second, WIDGET).await, Corrected::Applied);
    let rows = faulty.rows();
    assert_eq!(
        correct(&store, 7, first, 9 * WIDGET).await,
        Corrected::Refused
    );
    assert_eq!(faulty.rows(), rows, "the refused reuse wrote nothing");
    assert_eq!(fleet_widgets(&store).await, 2 * WIDGET);
}

/// CN4 HOLE 1 (red before C2): a correction served by node N lands its delta in N's OWN usage row
/// (C1 §4, decision 1 of the brief), and N's batch writes that same row as a BLIND Put of an
/// ABSOLUTE total computed from N's committed totals before the correction. Ruling 4 then
/// re-drives the identical in-doubt batch, which the store applies (its only predicates are the
/// journal head and owner, untouched by the correction): the operator's credit is erased, while
/// its receipt still answers "already applied". Green with C2: corrections write their own row kind
/// (`correction_rows::NODE_CORRECTION`), which the batch never writes.
#[tokio::test]
async fn a_redriven_batch_never_erases_a_correction_written_to_the_same_node_row() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let mut node = Flusher::new(store.clone(), 1);
    let first = node.prepare(1, &tick(5 * WIDGET), &[]).await;
    assert!(applied(&commit(&store, &first).await));
    node.adopt(&first);

    let second = node.prepare(2, &tick(2 * WIDGET), &[]).await;
    faulty.arm(journal_namespace(1), Fault::LoseBeforeWrite);
    assert!(matches!(
        commit(&store, &second).await,
        SubmitResult::Uncertain
    ));

    let op = [0xC1; 16];
    assert_eq!(correct(&store, 1, op, 3 * WIDGET).await, Corrected::Applied);
    assert_eq!(fleet_widgets(&store).await, 8 * WIDGET);

    let redriven = store
        .retry(pending(&second))
        .await
        .expect("retained")
        .result;
    assert!(
        applied(&redriven),
        "the identical re-drive applies: {redriven:?}"
    );
    assert_eq!(
        correct(&store, 1, op, 3 * WIDGET).await,
        Corrected::AlreadyApplied,
        "the receipt says the correction is done"
    );
    assert_eq!(
        fleet_widgets(&store).await,
        10 * WIDGET,
        "5 accrued + 3 credited + 2 accrued: the re-driven batch must not erase the credit"
    );
}

// --- (f) fleet grant renewal (B5) --------------------------------------------------------------
//
// B5 (money/B5 5552d0d3b1) is NOT on this base and was NOT cherry-picked: its four commits change
// fleet_cap.rs / fleet_caps.rs (another nurse's files) and carry an expectation change awaiting the
// doctor. The test below is written against B5's exported signatures; the joiner enables it once
// B5 is joined (`FLEET` = the fleet cap records namespace `fleet_caps.rs` names `NS`; make it
// visible to this module or restate it). EXPECTED RED against 5552d0d3b1: `renew` answers an
// uncertain outcome with `Error::Unsettled` and does not re-drive the retained attempt, so the next
// renewal re-decides from the record that already holds the first grant and grants AGAIN (the
// first grant is stranded: under-admission, never overshoot, but not exactly once). Green once B5
// keeps the retained attempt (PendingId + planned answers) and re-drives it identically before
// observing again (ruling 4): the store's slot replay answers `Applied` and the node adopts it.
//
// #[tokio::test]
// async fn a_grant_renewal_retried_after_an_uncertain_outcome_never_grants_twice() {
//     use crate::persistence::fleet_caps::{Ask, Capped, Caps, Figures, FleetCapStore, Renewal};
//     let faulty = Faulty::new();
//     let store = process(&faulty).await;
//     let fleet = FleetCapStore::new(store.clone());
//     let none: [(&str, u128); 0] = [];
//     let four = Figures { tokens_micros: 4, ..Figures::default() };
//     let renewal = Renewal {
//         bucket: "group:widgets@day",
//         window: 1,
//         capped: Capped {
//             caps: Caps { requests: None, tokens_micros: Some(10), spend: None },
//             count: "widgets",
//             units: &none,
//         },
//         ask: Ask { need: four.clone(), want: four },
//         floor: Figures::default(),
//     };
//     faulty.arm(FLEET, Fault::ApplyLoseReply);
//     assert!(fleet.renew(std::slice::from_ref(&renewal)).await.is_err(), "in doubt");
//     assert_eq!(faulty.crossings(FLEET), [Seen::Applied], "the store granted 4");
//     let retried = fleet.renew(std::slice::from_ref(&renewal)).await.expect("renewed");
//     assert_eq!(retried.len(), 1);
//     assert_eq!(
//         fleet.granted_unit("group:widgets@day", 1, "widgets").await.expect("reads"),
//         Some(4),
//         "the retry resolves the uncertain grant; it never grants it a second time"
//     );
// }

// --- (8) removal of evidence: nothing stored can re-apply a past tick --------------------------

/// Which kind of row a tick of `node` wrote, or `None` when it is none of the expected kinds.
fn row_kind(at: &Address, value: &[u8], node: u64) -> Option<&'static str> {
    if at.namespace == journal_namespace(node).0 {
        return match at.key.get(JOURNAL.0.len() + 8) {
            Some(b'H') => Some("journal head"),
            Some(b'O') => Some("journal owner"),
            Some(b'R') => Some("journal line"),
            _ => None,
        };
    }
    let own_total = at.key.first() == Some(&b'N')
        && at.key.ends_with(&node.to_be_bytes())
        && value.len() == 18
        && value.first() == Some(&1);
    if at.namespace == usage_partition().0 && own_total {
        return Some("own usage total");
    }
    if at.namespace == metering_partition().0 && own_total {
        return Some("own metering total");
    }
    if (at.namespace == NODE_USAGE.0 || at.namespace == NODE_METERING.0)
        && at.key.first() == Some(&b'P')
    {
        return Some("partition index");
    }
    None
}

/// The cold path keeps NO per-operation custody: after N ticks and a restart, every row a tick
/// wrote is the node's journal head or owner, a line (signed evidence; no path folds a stored line
/// into a cell), an own ABSOLUTE total (re-putting it changes nothing; only its node writes it,
/// and that node died with its process) or a partition index. No intent, no checkpoint, no
/// recovery head: nothing a stale recoverer could re-select, and the restarted process never
/// touches the dead node's rows. Re-point at B3's flusher at the join. GREEN on the base.
#[tokio::test]
async fn after_ticks_and_a_restart_no_stored_row_can_reapply_a_past_tick() {
    let faulty = Faulty::new();
    let store = process(&faulty).await;
    let mut node = Flusher::new(store.clone(), 1);
    let before = faulty.rows();
    for at in 1..=5u64 {
        let micros = i128::from(at) * WIDGET / 4;
        let batch = node
            .prepare(at, &tick(micros), &[(metered_cell(), micros)])
            .await;
        assert!(applied(&commit(&store, &batch).await));
        node.adopt(&batch);
    }
    let after = faulty.rows();
    let written: BTreeMap<Address, Vec<u8>> = after
        .iter()
        .filter(|(at, value)| before.get(*at) != Some(*value))
        .map(|(at, value)| (at.clone(), value.clone()))
        .collect();
    let mut kinds: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (at, value) in &written {
        let kind = row_kind(at, value, 1).unwrap_or_else(|| {
            panic!("a tick wrote a row that is no head, owner, line, own total or index: {at:?}")
        });
        *kinds.entry(kind).or_default() += 1;
    }
    assert_eq!(
        kinds,
        BTreeMap::from([
            ("journal head", 1),
            ("journal owner", 1),
            ("journal line", 5 * LINES_PER_TICK),
            ("own usage total", 2),
            ("own metering total", 1),
            ("partition index", 2),
        ])
    );

    drop(node);
    drop(store);
    let restarted = process(&faulty).await;
    assert!(
        leftover_custody(&restarted)
            .await
            .expect("the custody scan")
            .is_none(),
        "no per-unit custody row exists"
    );
    let mut new = Flusher::new(restarted.clone(), 2);
    for at in 1..=3u64 {
        let batch = new
            .prepare(at, &tick(WIDGET), &[(metered_cell(), WIDGET)])
            .await;
        assert!(applied(&commit(&restarted, &batch).await));
        new.adopt(&batch);
    }
    let later = faulty.rows();
    for (at, value) in &written {
        assert_eq!(
            later.get(at),
            Some(value),
            "the dead node's row is final: {at:?}"
        );
    }
    assert_eq!(
        fleet(&restarted).await,
        totals(15 * WIDGET / 4 + 3 * WIDGET, 8),
        "every tick counted once across the restart"
    );
}
