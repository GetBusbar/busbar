// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 IX-G (RUN-ONCE billing, designs/RUN-ONCE-BILLING.md section "Tests" + AMENDMENT A-G): the
//! failure table of one run's money, across BOTH halves as they are built: the work side
//! (IX-C, `plane_driver::port_work::StoreWork`: `open_run`, `flush_runs`, `RunOpening::committed`,
//! `expired_runs`, `settle_run`) and the money side (IX-D, `governance::batch::run_tail`:
//! `RunBook::{bind, state, resolve, board, rode, bound, settle}`, `RunTail`, the receipt). This file is the IX JOIN's test
//! file (IX-J): it needs IX-C and IX-D together and lands with the join (branch money/IX-G2 =
//! IX-D 7cd83fa820 + IX-C fcf8fe4813).
//!
//! THE FAR END IS A MOCK, AND EVERY ASSERTION READS IT: the store is the in-tree test backend
//! (`persistence::test_backend::Backend`): its `sent` list is every candidate it RECEIVED, its
//! `rows` are what it holds; the paid dispatch goes to [`FarEnd`], which records every request it
//! received. No assertion counts a local variable of the test.
//!
//! THE TICK is driven here in the order the IX-D ledger gives for the join (`resolve` -> the run
//! rows ride one candidate -> decided -> `flush_runs(bound)` -> `settle` -> `settle_run`), with
//! the run rows committed `Absent` through the real candidate path (`CoreStore::submit_traced`).
//! MW's money writer (one candidate with W and the node's tails) is not at either tip: the
//! same-candidate proof (designer 1A point 1) is MW's join test, not this file's.
//!
//! ONE OWNER OF EXPIRY (designer 1A point 9, ruled): StoreWork hands the expired run out ONCE
//! (`expired_runs`), the money writer writes the unread receipt (`RunTail::closed`, reason
//! expired), and settle (on that receipt's commit) frees the slot (`settle_run`).
//!
//! The red (on behaviour, never on compile; at 2897b368a3 over IX-C a9711bcfd2): a create past its
//! deadline must answer 503 WITH THE STALL CODE (`ReasonCode::DurabilityUnavailable`, Retry-After,
//! designer 1A point 4); the IX-C stub answered Internal. IX-C fcf8fe4813 answers `STALLED`.
//! Kind-neutral: a made-up plane instance, made-up classes (widgets, gadgets).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::caps::RefusalCode;
use busbar_contract::count::Count;
use busbar_contract::persistence::{
    BackendInfo, Call, Candidate, ClockObservation, CommitKey, DatasetId, Decision, ExpectedValue,
    Mutation, Page, PersistenceBackend, Predicate, PreparedCandidate, Read, ReadResult, Scan,
    CANDIDATE_VERSION,
};
use busbar_contract::plane::codes::wire_code;
use busbar_contract::Secret;
use busbar_plugin_sdk::fail::refused::{R_INVALID, R_RATE_LIMITED};

use crate::governance::batch::run_tail::{
    binding_address, receipt_address, receipt_digest, Boarding, Rode, RunBinding, RunBook,
    RunConflict, RunEnd, RunId, RunMark, RunReading, RunReceipt, RunTail, RunUsage, UnreadReason,
    RUN_MONEY,
};
use crate::governance::batch::{CellKey, Segment};
use crate::governance::MeterKey;
use crate::host_work::{RecoveryBinding, Reference, Work, WorkBounds, WORK_SCHEMA};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::ScopedStore;
use crate::persistence::test_backend::{attach, Backend};
use crate::plane_driver::port_auth::subject_identity;
use crate::plane_driver::port_intents::{DurableWork, Namespace};
use crate::plane_driver::port_work::{
    ExpiredRun, RunFlush, RunNotRecorded, RunOpening, StoreWork, DURABILITY_RETRY_AFTER_S,
};

/// The made-up plane instance that opens the runs (the run id's instance).
const INSTANCE: &str = "widgets";
/// The creator's (payer's) bucket: the binding's chain.
const CREATOR: &str = "group:creators@day";
/// A bucket of whoever states the final: never billed for the run.
const STATER: &str = "group:staters@day";
const WINDOW: u64 = 86_400 * 19_675;
const LANE: &str = "widget-plane/runs";
/// The creator's key id (the binding's member, the metering row's key).
const MEMBER: &str = "key-widget-creator";
const OPENED_MS: u64 = 1_000_000;
/// A plane-stated run lifetime (seconds).
const LIFETIME_S: u32 = 60;

fn who() -> Namespace {
    Namespace {
        plugin: "plane-widgets".into(),
        name: INSTANCE.into(),
        instance: 1,
        slot: 0,
    }
}

fn binding_of(subject: &str, _now_s: u64) -> Result<RecoveryBinding, &'static str> {
    Ok(RecoveryBinding {
        principal: subject.to_owned(),
        generation: "g1".into(),
        created_at: 7,
        expires_at: None,
    })
}

/// One process's work custody over the shared store, on `clock` (wall ms).
fn work(store: &Arc<CoreStore>, clock: &Arc<AtomicU64>, max_live: usize) -> StoreWork {
    let clock = Arc::clone(clock);
    let work = StoreWork::new(
        Arc::clone(store),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .with_bounds(WorkBounds {
        max_live,
        ..WorkBounds::DEFAULT
    });
    work.set_recovery_ready(true);
    work
}

/// The store mock and one attached store over it (`sent` lists only this store's commits).
async fn far_store() -> (Arc<Backend>, Arc<CoreStore>) {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone()).await);
    (backend, store)
}

/// The store mock behind a switch that PARKS every commit until released, so two nodes both read
/// and both send before either applies (IX-G REVIEW 15:32 CHANGE 1).
struct Parked {
    inner: Arc<Backend>,
    paused: AtomicBool,
    /// Commits received (parked or not).
    parked: AtomicUsize,
    released: tokio::sync::Notify,
}

impl Parked {
    fn new(inner: Arc<Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            paused: AtomicBool::new(false),
            parked: AtomicUsize::new(0),
            released: tokio::sync::Notify::new(),
        })
    }
    fn pause(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
        if !paused {
            self.released.notify_waiters();
        }
    }
    async fn ready(&self) {
        loop {
            let released = self.released.notified();
            if !self.paused.load(Ordering::SeqCst) {
                return;
            }
            released.await;
        }
    }
}

impl PersistenceBackend for Parked {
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
            self.parked.fetch_add(1, Ordering::SeqCst);
            self.ready().await;
            self.inner.commit(prepared, key).await
        })
    }
}

/// One more process's store over `parked` (its own writer), as the test store attaches.
async fn parked_store(parked: &Arc<Parked>, writer: u8) -> Arc<CoreStore> {
    use crate::persistence::facade::{Limits, WriterAuthority};
    let backend: Arc<dyn PersistenceBackend> = parked.clone();
    let store = CoreStore::attach(
        backend,
        WriterAuthority {
            writer_epoch: 2,
            writer: [writer; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 16,
            conflict_retries: 2,
            scan_items: 2,
            scan_bytes: 8192,
        },
    )
    .await
    .expect("the test store attaches");
    store
        .open_record_generation()
        .await
        .expect("the record generation opens");
    Arc::new(store)
}

/// The log lines written while a [`Logs`] is the default subscriber (the coded reports).
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    /// Capture this thread's log lines until the guard drops.
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    }
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn binding() -> RunBinding {
    RunBinding::new(vec![CREATOR.into()], LANE, MEMBER).unwrap()
}

fn run_id(run: Reference) -> RunId {
    RunId::new(INSTANCE, run).unwrap()
}

fn meter() -> MeterKey {
    (
        MEMBER.into(),
        19_675,
        LANE.into(),
        "widget-provider".into(),
        0,
        "group:creators".into(),
        "widget-card-v3".into(),
    )
}

/// The stating request's admitted reading: it reads the creator's window AND its own bucket's.
fn reading() -> RunReading {
    RunReading {
        windows: [(CREATOR.to_string(), WINDOW), (STATER.to_string(), WINDOW)]
            .into_iter()
            .collect(),
        era: None,
        meter: meter(),
    }
}

fn units(widgets: i128, gadgets: i128) -> BTreeMap<String, Count> {
    [
        ("widgets".to_string(), Count::from_micros(widgets)),
        ("gadgets".to_string(), Count::from_micros(gadgets)),
    ]
    .into_iter()
    .collect()
}

fn usage(run: Reference, evidence: u8, widgets: i128, gadgets: i128) -> RunUsage {
    RunUsage {
        run: run_id(run),
        evidence: [evidence; 32],
        units: units(widgets, gadgets),
    }
}

/// THE FAR END a create's paid FORWARD goes to: it records every request it received.
#[derive(Default)]
struct FarEnd {
    received: Mutex<Vec<String>>,
}

impl FarEnd {
    fn received(&self) -> Vec<String> {
        self.received.lock().unwrap().clone()
    }
}

/// THE CREATE'S ANSWER PATH, in the join's order (IX-C ledger NEEDS on the decider): the run is
/// opened and bound on the request, then the create WAITS for its run to be recorded, and only
/// then sends its paid FORWARD to the far end. Ok = the reference the plane answers.
/// Refused: the wait's own refusal (the create answers it; nothing is forwarded).
async fn answer(
    opening: RunOpening,
    deadline: Instant,
    far: &FarEnd,
) -> Result<Box<str>, RunNotRecorded> {
    let reference = opening.committed(deadline).await?;
    far.received
        .lock()
        .unwrap()
        .push(format!("FORWARD {reference}"));
    Ok(reference)
}

fn soon() -> Instant {
    Instant::now() + Duration::from_millis(20)
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// One node's money side: its id, its run book (the money writer's), and the riders of a candidate
/// whose outcome the store has not decided (sent again, unchanged, until it decides).
struct Node {
    id: u64,
    book: RunBook,
    riding: Vec<Boarding>,
}

impl Node {
    fn new(id: u64) -> Self {
        Self {
            id,
            book: RunBook::new(),
            riding: Vec::new(),
        }
    }
}

/// How one candidate of run rows was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Commit {
    Nothing,
    Applied,
    Conflict,
    /// Refused before any effect, or its reply lost: the rows ride the next tick.
    Undecided,
}

/// Commit the riders' rows (each `Absent`, as MW's `Rider` carries it) as one candidate through
/// the real candidate path.
async fn commit(store: &CoreStore, rides: &[Boarding]) -> Commit {
    let prepared = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates: rides
            .iter()
            .map(|ride| Predicate {
                address: ride.address.clone(),
                expected: ExpectedValue::Absent,
            })
            .collect(),
        mutations: rides
            .iter()
            .map(|ride| Mutation::Put {
                address: ride.address.clone(),
                value: ride.value.clone(),
            })
            .collect(),
        time: None,
        result: Secret::new(Vec::new()),
    })
    .unwrap();
    let Ok((submission, _)) = store.submit_traced(prepared).await else {
        return Commit::Undecided;
    };
    match submission.result {
        SubmitResult::Decided(decision) => match &*decision {
            Decision::Applied(_) => Commit::Applied,
            Decision::ConditionConflict => Commit::Conflict,
            other => panic!("unexpected decision {other:?}"),
        },
        _ => Commit::Undecided,
    }
}

/// ONE point read of the riders' rows, in order (`None` = absent): what MW's `seen` carries.
async fn read_rows(store: &CoreStore, rides: &[Boarding]) -> Vec<Option<Vec<u8>>> {
    let observed = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses: rides.iter().map(|ride| ride.address.clone()).collect(),
            time: None,
        }))
        .await
        .expect("the conflict read");
    let ReadResult::Values { values, .. } = observed else {
        panic!("the conflict read answered no values");
    };
    let seal = crate::seal::lend();
    values
        .into_iter()
        .map(|value| value.map(|bytes| bytes.expose(&seal).clone()))
        .collect()
}

/// THE TICK's money part for one node: bind each held final to its committed binding, board every
/// held run row (`RunBook::board`) onto ONE candidate with any undecided riders, then tell each
/// rider its end (`RunBook::rode`): applied = committed; conflict = what its row reads (same:
/// already applied, other: refused, absent: held again); undecided = the riders are sent again.
async fn tick(store: &CoreStore, node: &mut Node) -> Commit {
    node.book.resolve(store, node.id).await.unwrap();
    let mut rides = std::mem::take(&mut node.riding);
    rides.extend(node.book.board());
    if rides.is_empty() {
        return Commit::Nothing;
    }
    let decided = commit(store, &rides).await;
    match decided {
        Commit::Applied => {
            for ride in rides {
                node.book.rode(ride.id, Rode::Committed);
            }
        }
        Commit::Conflict => {
            let seen = read_rows(store, &rides).await;
            for (ride, row) in rides.into_iter().zip(seen) {
                node.book.rode(ride.id, Rode::Conflicted(vec![row]));
            }
        }
        Commit::Undecided | Commit::Nothing => node.riding = rides,
    }
    decided
}

/// The tick's work part: write each run row whose binding THIS node knows committed.
async fn flush(work: &StoreWork, node: &Node) -> RunFlush {
    let book = &node.book;
    let bound = |instance: &str, run: &Reference| book.bound(instance, run);
    work.flush_runs(&bound).await
}

/// THE SETTLE HOOK (amendment E): every decided end, in order; core settles the work of each run
/// whose receipt is now committed.
async fn settle(work: &StoreWork, node: &mut Node) -> Vec<(RunId, RunEnd, bool)> {
    let mut ends = Vec::new();
    node.book
        .settle(|run, end, receipted| ends.push((run.clone(), end, receipted)));
    for (run, _, receipted) in &ends {
        if *receipted {
            let instance: Arc<str> = Arc::from(run.instance());
            work.settle_run(&instance, *run.reference()).await.unwrap();
        }
    }
    ends
}

/// A create on `node`: the run opened on the request (no store call), its binding held for the
/// next candidate.
fn open(work: &StoreWork, node: &mut Node, who: &Namespace) -> RunOpening {
    let opening = work
        .open_run(
            &who.caller(),
            &subject_identity("alice"),
            "/runs/1",
            LIFETIME_S,
        )
        .expect("a run opens on the request");
    node.book.bind(run_id(opening.run()), binding());
    opening
}

/// A create whose store is up: one tick commits the binding, writes the work row, and the create
/// sends its FORWARD.
async fn created(store: &CoreStore, work: &StoreWork, node: &mut Node, far: &FarEnd) -> Reference {
    let who = who();
    let opening = open(work, node, &who);
    let run = opening.run();
    assert_eq!(tick(store, node).await, Commit::Applied);
    assert_eq!(flush(work, node).await.written, 1);
    answer(opening, later(), far)
        .await
        .expect("the run is recorded");
    let _ = settle(work, node).await;
    run
}

/// The work row of `run` as the store holds it (and its lifetime).
async fn work_row(store: &Arc<CoreStore>, run: Reference) -> Option<(Work, Option<u32>)> {
    let rows = ScopedStore::host_private(
        Arc::clone(store),
        INSTANCE,
        [WORK_SCHEMA.as_str().to_string()],
    )
    .unwrap();
    let row = rows.get(WORK_SCHEMA.as_str(), &run).await.unwrap()?;
    Work::read_run(&Arc::from(INSTANCE), run, row.expose(&crate::seal::lend()))
}

/// The run money rows the store mock HOLDS.
fn held_run_rows(backend: &Backend) -> usize {
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .keys()
        .filter(|address| address.namespace == RUN_MONEY.0)
        .count()
}

/// `run`'s receipt as the store mock holds it.
fn held_receipt(backend: &Backend, run: Reference) -> Option<RunReceipt> {
    let at = receipt_address(&run_id(run)).unwrap();
    let state = backend.state.lock().unwrap();
    let value = state.rows.get(&at)?;
    let seal = crate::seal::lend();
    let receipt = RunReceipt::decode(value.expose(&seal)).unwrap();
    Some(receipt)
}

/// Every Put the store mock RECEIVED (applied or not) outside core's run money rows.
fn received_puts_outside_run_money(backend: &Backend) -> usize {
    backend
        .state
        .lock()
        .unwrap()
        .sent
        .iter()
        .flat_map(|prepared| prepared.candidate().mutations.iter())
        .filter(|mutation| {
            matches!(mutation, Mutation::Put { address, .. } if address.namespace != RUN_MONEY.0)
        })
        .count()
}

/// Design test 2: the get of a finished run, stated on ANOTHER node, bills the run's CREATOR once
/// (the binding's chain, its lane, its member), never the stating request's own bucket.
#[tokio::test]
async fn a_finished_run_bills_its_creator_once_not_the_stating_request() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let creator_work = work(&store, &clock, 8);
    let mut creator = Node::new(7);
    let run = created(&store, &creator_work, &mut creator, &far).await;
    assert_eq!(far.received().len(), 1, "the create forwarded once");

    let mut stater = Node::new(8);
    stater.book.state(usage(run, 1, 3_000_000, 0), reading());
    stater.book.resolve(&store, stater.id).await.unwrap();
    let held = stater.book.held();
    assert_eq!(held.len(), 1, "the final rides the next candidate");
    let cells: Vec<(CellKey, i128)> = held[0]
        .money()
        .expect("a final moves money")
        .cells()
        .map(|(key, n)| (key.clone(), *n))
        .collect();
    assert_eq!(
        cells,
        vec![(
            CellKey {
                bucket: CREATOR.into(),
                window: WINDOW,
                segment: Segment::Unit {
                    lane: LANE.into(),
                    unit: "widgets".into(),
                    era: None,
                },
            },
            3_000_000
        )],
        "billed to the binding's bucket on its lane; the stater's bucket is not charged"
    );
    assert_eq!(tick(&store, &mut stater).await, Commit::Applied);
    let receipt = held_receipt(&backend, run).expect("the store holds the receipt");
    assert_eq!(receipt.mark, RunMark::Billed);
    assert_eq!(
        receipt.digest,
        receipt_digest(&run_id(run), &units(3_000_000, 0))
    );
    assert_eq!(stater.book.stats().billed, 1);
    let ends = settle(&creator_work, &mut stater).await;
    assert_eq!(ends, vec![(run_id(run), RunEnd::Billed, true)]);
    assert!(
        !work_row(&store, run).await.unwrap().0.live,
        "core settled the work on the receipt's commit"
    );
}

/// A lost ack on the final: the store applied it and the reply was lost. The next tick states it
/// again and the stored receipt answers already applied: the run is billed once.
#[tokio::test]
async fn a_lost_ack_on_a_final_bills_the_run_once() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 8);
    let mut node = Node::new(7);
    let run = created(&store, &w, &mut node, &far).await;
    node.book
        .state(usage(run, 1, 3_000_000, 2_000_000), reading());
    backend.lose_reply.store(true, Ordering::SeqCst);
    let mut decided = Vec::new();
    for _ in 0..4 {
        decided.push(tick(&store, &mut node).await);
    }
    assert!(
        node.book.held().is_empty() && node.riding.is_empty() && node.book.riding() == 0,
        "decided within the ticks: {decided:?}"
    );
    let stats = node.book.stats();
    assert_eq!(
        stats.billed + stats.already_applied,
        1,
        "one end for the final, whichever path decided it: {decided:?}"
    );
    assert_eq!(stats.refused, 0);
    assert_eq!(
        held_receipt(&backend, run).unwrap().digest,
        receipt_digest(&run_id(run), &units(3_000_000, 2_000_000))
    );
    assert_eq!(held_run_rows(&backend), 2, "one binding and one receipt");
}

/// THE CREATE WAITS ON THE BINDING'S COMMIT (designer 1A point 3), a lost ack included: while the
/// binding is not known committed no work row is written and nothing is forwarded; once it is
/// (applied, or read back equal) the row is written and the create forwards once.
#[tokio::test]
async fn a_lost_ack_on_a_binding_writes_no_work_row_until_the_binding_is_known_committed() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 8);
    let mut node = Node::new(7);
    let who = who();
    let opening = open(&w, &mut node, &who);
    let run = opening.run();
    backend.lose_reply.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        let _ = tick(&store, &mut node).await;
        if !node.book.bound(INSTANCE, &run) {
            assert_eq!(flush(&w, &node).await.written, 0);
            assert!(
                work_row(&store, run).await.is_none(),
                "no work row before its binding is known committed"
            );
            assert!(far.received().is_empty());
        }
    }
    assert!(
        node.book.bound(INSTANCE, &run),
        "the binding is known committed"
    );
    assert_eq!(flush(&w, &node).await.written, 1);
    answer(opening, later(), &far).await.unwrap();
    assert_eq!(far.received().len(), 1, "the far end received ONE forward");
    assert!(work_row(&store, run).await.unwrap().0.live);
}

/// A final stated CONCURRENTLY on two nodes (two evidence digests, one final: amendment F): one
/// receipt, billed once; the loser is already applied. IX-G REVIEW 15:32 CHANGE 1: two stores
/// attached to one backend, and the mock PARKS every commit until both nodes have read and sent,
/// so neither applies before the other has sent.
#[tokio::test]
async fn a_final_stated_concurrently_on_two_nodes_bills_once() {
    let backend = Arc::new(Backend::default());
    let parked = Parked::new(Arc::clone(&backend));
    let store = parked_store(&parked, 4).await;
    let other_store = parked_store(&parked, 5).await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 8);
    let mut a = Node::new(7);
    let run = created(&store, &w, &mut a, &far).await;
    let mut b = Node::new(8);
    a.book.state(usage(run, 1, 3_000_000, 0), reading());
    b.book.state(usage(run, 2, 3_000_000, 0), reading());
    let from = parked.parked.load(Ordering::SeqCst);
    parked.pause(true);
    let release = async {
        while parked.parked.load(Ordering::SeqCst) < from + 2 {
            tokio::task::yield_now().await;
        }
        parked.pause(false);
    };
    let (first, second, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(tick(&store, &mut a), tick(&other_store, &mut b), release)
    })
    .await
    .expect("both nodes send before either applies, then both decide");
    let mut decided = [first, second];
    decided.sort_by_key(|c| *c as u8);
    assert_eq!(decided, [Commit::Applied, Commit::Conflict]);
    assert!(
        a.book.held().is_empty()
            && b.book.held().is_empty()
            && a.riding.is_empty()
            && b.riding.is_empty()
    );
    assert_eq!(a.book.stats().billed + b.book.stats().billed, 1);
    assert_eq!(
        a.book.stats().already_applied + b.book.stats().already_applied,
        1
    );
    assert_eq!(a.book.stats().refused + b.book.stats().refused, 0);
    assert_eq!(held_run_rows(&backend), 2, "one binding and ONE receipt");
}

/// The node dies after stating the final and before its candidate commits; a fresh process finds
/// the live run (the recovery scan), states its final, and the run is billed once; a later poll
/// is already applied.
#[tokio::test]
async fn a_final_after_a_restart_bills_the_run_once() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let old_work = work(&store, &clock, 8);
    let mut old = Node::new(7);
    let run = created(&store, &old_work, &mut old, &far).await;
    old.book.state(usage(run, 1, 3_000_000, 0), reading());
    old.book.resolve(&store, old.id).await.unwrap();
    let _in_flight = old.book.board();
    drop(old);
    drop(old_work);
    drop(store);
    assert!(
        held_receipt(&backend, run).is_none(),
        "nothing committed before the crash"
    );

    // IX-G REVIEW 15:32 CHANGE 2: a FRESH store attached to the backend, and the final is stated
    // for the run the fresh process's recovery scan finds, not by hand.
    let store = Arc::new(attach(backend.clone()).await);
    let fresh_work = work(&store, &clock, 8);
    let mut fresh = Node::new(9);
    let who = who();
    let recovered = fresh_work.recoverable(&who.caller()).await.unwrap();
    assert_eq!(recovered.len(), 1, "the fresh process polls the live run");
    let found = crate::host_work::parse_reference(recovered[0].reference().as_bytes())
        .expect("the recovered work names its run");
    drop(recovered);
    assert_eq!(found, run, "the run the old process opened");
    fresh.book.state(usage(found, 2, 3_000_000, 0), reading());
    assert_eq!(tick(&store, &mut fresh).await, Commit::Applied);
    fresh.book.state(usage(found, 3, 3_000_000, 0), reading());
    assert_eq!(tick(&store, &mut fresh).await, Commit::Conflict);
    assert_eq!(fresh.book.stats().billed, 1);
    assert_eq!(fresh.book.stats().already_applied, 1);
    assert_eq!(held_receipt(&backend, run).unwrap().node, 9);
    let ends = settle(&fresh_work, &mut fresh).await;
    assert_eq!(
        ends,
        vec![
            (run_id(run), RunEnd::Billed, true),
            (run_id(run), RunEnd::AlreadyApplied, true),
        ]
    );
    assert!(!work_row(&store, run).await.unwrap().0.live);
}

/// A duplicate final is already applied; a final with ANOTHER digest is refused and counted, and
/// the stored receipt is never replaced.
#[tokio::test]
async fn a_duplicate_final_is_already_applied_and_another_digest_is_refused() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 8);
    let mut node = Node::new(7);
    let run = created(&store, &w, &mut node, &far).await;
    node.book.state(usage(run, 1, 3_000_000, 0), reading());
    assert_eq!(tick(&store, &mut node).await, Commit::Applied);
    node.book.state(usage(run, 5, 3_000_000, 0), reading());
    assert_eq!(tick(&store, &mut node).await, Commit::Conflict);
    node.book.state(usage(run, 1, 4_000_000, 0), reading());
    let logs = Logs::default();
    let capture = logs.capture();
    assert_eq!(tick(&store, &mut node).await, Commit::Conflict);
    drop(capture);
    // IX-G REVIEW 15:32 (still missing): the restated digest is the CODED line, not only a count.
    let text = logs.text();
    let coded: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("BUSBAR-8035"))
        .collect();
    assert_eq!(
        coded.len(),
        1,
        "one coded line for the restated final: {text}"
    );
    assert!(
        coded[0].contains(&run_id(run).to_string()) && coded[0].contains("Restated"),
        "the line names the run and the cause: {text}"
    );
    let stats = node.book.stats();
    assert_eq!(
        (stats.billed, stats.already_applied, stats.refused),
        (1, 1, 1)
    );
    assert!(
        node.book.held().is_empty() && node.book.riding() == 0,
        "nothing rides again"
    );
    let receipt = held_receipt(&backend, run).unwrap();
    assert_eq!(
        receipt.digest,
        receipt_digest(&run_id(run), &units(3_000_000, 0)),
        "the first receipt stands"
    );
    assert_eq!(receipt.evidence, [1; 32]);
    let ends = settle(&w, &mut node).await;
    assert!(matches!(
        ends.last(),
        Some((_, RunEnd::Refused(RunConflict::Restated { .. }), true))
    ));
}

/// Amendment F: the receipt digest is the run id and its (class, count) only: evidence, node,
/// window and cohort are not in it.
#[test]
fn the_receipt_digest_is_the_run_id_and_its_class_counts_only() {
    let run = *b"run-of-widgets-1";
    let first = RunTail::stated(
        &binding(),
        &usage(run, 1, 3_000_000, 2_000_000),
        &reading(),
        7,
    )
    .unwrap();
    let mut elsewhere = reading();
    elsewhere.windows.insert(CREATOR.into(), WINDOW + 86_400);
    let second = RunTail::stated(
        &binding(),
        &usage(run, 9, 3_000_000, 2_000_000),
        &elsewhere,
        8,
    )
    .unwrap();
    assert_eq!(first.receipt().digest, second.receipt().digest);
    assert_eq!(
        first.receipt().digest,
        receipt_digest(&run_id(run), &units(3_000_000, 2_000_000))
    );
    assert_ne!(
        first.receipt().digest,
        receipt_digest(&run_id(run), &units(3_000_000, 2_000_001))
    );
    assert_ne!(
        first.receipt().digest,
        receipt_digest(&run_id(*b"run-of-widgets-2"), &units(3_000_000, 2_000_000))
    );
}

/// ONE OWNER OF EXPIRY (designer 1A point 9): at its ceiling StoreWork hands the run out ONCE, the
/// money writer writes the unread receipt (reason expired), and its commit settles the work and
/// frees the slot. A late final bills nothing (already applied).
#[tokio::test]
async fn a_final_after_expiry_bills_nothing_and_the_run_closes_once() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 1);
    let mut node = Node::new(7);
    let run = created(&store, &w, &mut node, &far).await;
    let who = who();
    let caller = who.caller();

    // At its ceiling and the close margin (IX-C REVIEW 15:30 CHANGE 6 moves the close time; the
    // clock of this set-up follows it).
    clock.store(
        OPENED_MS + u64::from(LIFETIME_S) * 1_000 + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    assert!(
        w.recoverable(&caller).await.unwrap().is_empty(),
        "a run at its ceiling is never polled"
    );
    let instance: Arc<str> = Arc::from(INSTANCE);
    let expired = w.expired_runs();
    assert_eq!(expired, [ExpiredRun::unleased(Arc::clone(&instance), run)]);
    assert!(w.recoverable(&caller).await.unwrap().is_empty());
    assert!(w.expired_runs().is_empty(), "handed out once");
    for gone in expired {
        // The money writer takes the close (IX-C REVIEW 15:30 CHANGE 7).
        let (gone_instance, gone_run) = gone.hand_over();
        node.book.close(RunTail::closed(
            RunId::new(&gone_instance, gone_run).unwrap(),
            UnreadReason::Expired,
            [0; 32],
            node.id,
        ));
    }
    assert_eq!(
        w.open_run(&caller, &subject_identity("alice"), "/runs/2", LIFETIME_S)
            .err(),
        Some(R_RATE_LIMITED),
        "the slot is held until the receipt settles the run"
    );
    assert_eq!(tick(&store, &mut node).await, Commit::Applied);
    assert_eq!(
        held_receipt(&backend, run).unwrap().mark,
        RunMark::Unread(UnreadReason::Expired)
    );
    let ends = settle(&w, &mut node).await;
    assert_eq!(
        ends,
        vec![(run_id(run), RunEnd::Closed(UnreadReason::Expired), true)]
    );
    assert!(!work_row(&store, run).await.unwrap().0.live);
    w.open_run(&caller, &subject_identity("alice"), "/runs/2", LIFETIME_S)
        .expect("the settled run freed its slot");

    node.book.state(usage(run, 1, 3_000_000, 0), reading());
    assert_eq!(tick(&store, &mut node).await, Commit::Conflict);
    let stats = node.book.stats();
    assert_eq!(
        (stats.billed, stats.closed, stats.already_applied),
        (0, 1, 1)
    );
    assert_eq!(
        held_receipt(&backend, run).unwrap().mark,
        RunMark::Unread(UnreadReason::Expired),
        "the close stands; nothing billed"
    );
}

/// Amendment D: the plane states the lifetime; 0 or above 30 days is refused, before any charge
/// and with nothing sent to the store.
#[tokio::test]
async fn a_run_lifetime_is_refused_at_zero_and_above_thirty_days() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let w = work(&store, &clock, 8);
    let who = who();
    let alice = subject_identity("alice");
    for lifetime in [0, crate::host_work::MAX_RUN_LIFETIME_S + 1] {
        assert_eq!(
            w.open_run(&who.caller(), &alice, "/runs/1", lifetime).err(),
            Some(R_INVALID)
        );
    }
    assert!(backend.state.lock().unwrap().sent.is_empty());
    let opening = w
        .open_run(
            &who.caller(),
            &alice,
            "/runs/1",
            crate::host_work::MAX_RUN_LIFETIME_S,
        )
        .expect("thirty days is accepted");
    // IX-G REVIEW 15:32 CHANGE 4: the ACCEPTED open made no store call either.
    assert!(
        backend.state.lock().unwrap().sent.is_empty(),
        "the accepted open sent nothing to the store"
    );
    drop(opening);
}

/// Amendment C, the store down at create: the binding never commits, so no work row is written,
/// the FAR END RECEIVES NOTHING, and the create answers 503 WITH THE STALL CODE
/// (`DurabilityUnavailable`, designer 1A point 4), never "unsupported".
#[tokio::test]
async fn store_down_at_create_answers_503_with_the_stall_code_and_dispatches_nothing() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 8);
    let mut node = Node::new(7);
    let who = who();
    let opening = open(&w, &mut node, &who);
    let run = opening.run();
    for _ in 0..3 {
        backend.refuse_next.store(true, Ordering::SeqCst);
        assert_eq!(tick(&store, &mut node).await, Commit::Undecided);
        assert_eq!(
            flush(&w, &node).await,
            RunFlush {
                unbound: 1,
                ..RunFlush::default()
            }
        );
    }
    let refused = answer(opening, soon(), &far)
        .await
        .expect_err("a create whose run is not recorded may not dispatch");

    assert!(far.received().is_empty(), "the far end received nothing");
    // IX-G REVIEW 15:32 CHANGE 3: the EXACT commits, not just some: one per refused tick, each
    // carrying only the binding (its `Absent` predicate and its one put), nothing else.
    let at = binding_address(&run_id(run)).unwrap();
    let sent = backend.state.lock().unwrap().sent.clone();
    assert_eq!(
        sent.len(),
        3,
        "the store mock received one commit per refused tick"
    );
    for prepared in &sent {
        let candidate = prepared.candidate();
        assert!(
            matches!(
                candidate.predicates.as_slice(),
                [Predicate {
                    address,
                    expected: ExpectedValue::Absent,
                    ..
                }] if *address == at
            ),
            "only the binding's Absent predicate"
        );
        assert!(
            matches!(
                candidate.mutations.as_slice(),
                [Mutation::Put { address, .. }] if *address == at
            ),
            "only the binding's put"
        );
    }
    assert_eq!(
        received_puts_outside_run_money(&backend),
        0,
        "the store mock never received a work row"
    );
    assert_eq!(held_run_rows(&backend), 0, "the store holds no binding");
    assert!(work_row(&store, run).await.is_none());

    assert_eq!(
        wire_code(refused.code),
        RefusalCode::DurabilityUnavailable,
        "the durability refusal (the stall code), never unsupported or internal: {refused:?}"
    );
    assert_eq!(crate::plane_driver::refusal_status(refused.code), 503);
    assert_eq!(
        refused.retry_after_s, DURABILITY_RETRY_AFTER_S,
        "Retry-After as every 503 durability_unavailable"
    );
}

/// Rule 3: a run id binds once. A second binding of the same run (another node, another payer) is
/// refused by the binding row's `Absent`, counted, never known committed on that node (so its
/// work row is never written there), and the first payer stands.
#[tokio::test]
async fn a_run_id_binds_once() {
    let (backend, store) = far_store().await;
    let clock = Arc::new(AtomicU64::new(OPENED_MS));
    let far = FarEnd::default();
    let w = work(&store, &clock, 8);
    let mut first = Node::new(7);
    let run = created(&store, &w, &mut first, &far).await;
    let mut second = Node::new(8);
    let other = RunBinding::new(vec![STATER.into()], LANE, "key-widget-other").unwrap();
    second.book.bind(run_id(run), other);
    assert_eq!(tick(&store, &mut second).await, Commit::Conflict);
    assert_eq!(second.book.stats().refused, 1);
    assert!(!second.book.bound(INSTANCE, &run));
    assert_eq!(held_run_rows(&backend), 1, "one binding");
    let at = binding_address(&run_id(run)).unwrap();
    let held = backend
        .state
        .lock()
        .unwrap()
        .rows
        .get(&at)
        .cloned()
        .unwrap();
    assert_eq!(
        RunBinding::decode(held.expose(&crate::seal::lend())).unwrap(),
        binding(),
        "the payer cannot be restated"
    );
}
