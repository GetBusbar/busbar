// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 MW: money's own per-node candidate per tick, through the REAL candidate path: a
//! [`MoneyWriter`] over the in-tree memory Store behind a fault wrapper that can declare a request
//! bound, accept less than it declares, refuse a commit before the Store sees it, apply one and
//! lose its reply, or apply one and never answer (the stalled audit destination). Every commit the
//! wrapper forwards is one Store commit. Every money assertion reads the Store (`read_bucket`, the
//! watermark row), never the writer's memory alone. Made-up units: widgets and gadgets.

use super::*;

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Failure, Page, PersistenceBackend,
    Scan,
};
use busbar_kernel_ledger::cost::RawRateEra;
use tokio::time::Instant;

use crate::governance::batch::fold;
use crate::governance::batch::run_tail::RUN_RIDER_IDS;
use crate::governance::persistence::node_cells::read_bucket;
use crate::governance::{cohort_tag, BudgetEra};
use crate::persistence::facade::Limits;
use crate::real_store::memory_backend::MemoryBackend;
use crate::writer_takeover::take_over;

const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 86_400 * 19_675;
const BUCKET: &str = "group:widgets@day";
const LANE: &str = "widget-lane";
/// Bound on any wait, so a tick that never decides fails instead of hanging.
const PATIENCE: Duration = Duration::from_secs(60);
/// An audit line row of the stalled audit destination (not money's).
const AUDIT: [u8; 16] = *b"test.audit.line\0";
/// A caller-id receipt row family (a stand-in for IX-D's run rows).
const RECEIPT: [u8; 16] = *b"test.receipt.v1\0";
/// Ticks a test drives before it calls a writer stuck.
const TICKS_TO_SETTLE: usize = 32;

/// The memory Store behind the faults, counting and keeping every commit it forwards.
struct Faults {
    inner: MemoryBackend,
    bound: Option<usize>,
    /// Every candidate that reached the Store (one Store commit each), in order.
    sent: Mutex<Vec<PreparedCandidate>>,
    /// Every candidate refused before the Store saw it.
    refused: Mutex<Vec<PreparedCandidate>>,
    /// Fail before write: every commit is refused (`Failure::Refused`), nothing written.
    refuse: AtomicBool,
    /// Let this many more commits reach the Store, then refuse every later one.
    allow: Mutex<Option<usize>>,
    /// Apply the next commit and lose its reply (`Failure::Unknown`).
    lose_reply: AtomicBool,
    /// Apply the next commit and never answer.
    never_answer: AtomicBool,
    /// The instance accepts less than it declares (0: as declared): a commit whose encoding does
    /// not fit is refused (`Failure::Refused`, as the plugin adapter maps a capacity refusal).
    accept: AtomicUsize,
    /// Park every commit (before it reaches the Store) until released (`NativeFaults::pause`).
    paused: AtomicBool,
    released: tokio::sync::Notify,
    /// The store layer's own attempt timeout (the plugin adapter's call deadline): a commit
    /// parked longer answers `Failure::Unknown` and applies nothing.
    attempt_timeout: Mutex<Option<Duration>>,
    /// Apply the next commit and answer a condition conflict (a store that retried its own write
    /// internally and saw it): the batch IS in the Store, the answer says it is not.
    conflict_after_apply: AtomicBool,
    /// A script of the next commits: `true` answers `Failure::Overloaded` (the host is busy, NOT a
    /// size answer) before the Store sees it, `false` forwards it; empty: every commit forwards.
    overload: Mutex<Vec<bool>>,
    /// Answer this many more commits with a condition conflict WITHOUT applying them (the store
    /// says a predicate failed; every row reads as it was).
    conflict_without_apply: AtomicUsize,
}

impl Faults {
    fn new(bound: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBackend::default(),
            bound,
            sent: Mutex::new(Vec::new()),
            refused: Mutex::new(Vec::new()),
            refuse: AtomicBool::new(false),
            allow: Mutex::new(None),
            lose_reply: AtomicBool::new(false),
            never_answer: AtomicBool::new(false),
            accept: AtomicUsize::new(0),
            paused: AtomicBool::new(false),
            released: tokio::sync::Notify::new(),
            attempt_timeout: Mutex::new(None),
            conflict_after_apply: AtomicBool::new(false),
            overload: Mutex::new(Vec::new()),
            conflict_without_apply: AtomicUsize::new(0),
        })
    }
    fn commits(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    fn sent_since(&self, from: usize) -> Vec<PreparedCandidate> {
        self.sent.lock().unwrap()[from..].to_vec()
    }
    fn attempts(&self) -> usize {
        self.commits() + self.refused.lock().unwrap().len()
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

impl PersistenceBackend for Faults {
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
    fn max_commit_bytes(&self) -> Option<usize> {
        self.bound
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            let overloaded = {
                let mut script = self.overload.lock().unwrap();
                !script.is_empty() && script.remove(0)
            };
            if overloaded {
                self.refused.lock().unwrap().push(prepared);
                return Err(Failure::Overloaded);
            }
            if self
                .conflict_without_apply
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                self.refused.lock().unwrap().push(prepared);
                return Ok(Decision::ConditionConflict);
            }
            let exhausted = {
                let mut allow = self.allow.lock().unwrap();
                match allow.as_mut() {
                    Some(0) => true,
                    Some(left) => {
                        *left -= 1;
                        false
                    }
                    None => false,
                }
            };
            let accept = self.accept.load(Ordering::SeqCst);
            let too_large = accept != 0 && {
                let mut out =
                    busbar_plugin_sdk::host_side::out_bufs::BufQueues::global().acquire(accept);
                busbar_ports::codec::store::encode_candidate(
                    &mut out,
                    &prepared,
                    &key,
                    &crate::seal::lend(),
                )
                .is_err()
            };
            if exhausted || too_large || self.refuse.load(Ordering::SeqCst) {
                self.refused.lock().unwrap().push(prepared);
                return Err(Failure::Refused);
            }
            self.sent.lock().unwrap().push(prepared.clone());
            let limit = *self.attempt_timeout.lock().unwrap();
            if let Some(limit) = limit {
                if tokio::time::timeout(limit, self.ready()).await.is_err() {
                    // The attempt timed out while parked: nothing applied, the outcome unknown.
                    return Err(Failure::Unknown);
                }
            }
            self.ready().await;
            let decision = self.inner.commit(prepared, key).await;
            if self.conflict_after_apply.swap(false, Ordering::SeqCst) {
                return decision.map(|_| Decision::ConditionConflict);
            }
            if self.lose_reply.swap(false, Ordering::SeqCst) {
                return Err(Failure::Unknown);
            }
            if self.never_answer.swap(false, Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            decision
        })
    }
}

/// One writer process over `faults`, admitted as a node's boot leaves it (first start published,
/// so a second writer registers at once), with production's commit-size policy.
async fn writer(faults: &Arc<Faults>) -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = faults.clone();
    let mut startup = crate::persistence::startup::Startup::new(
        backend,
        Limits {
            pending_operations: 1024,
            conflict_retries: 8,
            scan_items: 4096,
            scan_bytes: 32 * 1024 * 1024,
        },
        true,
    )
    .expect("valid test storage authority");
    loop {
        use crate::persistence::startup::Progress;
        match startup.advance().await.expect("storage startup") {
            Progress::Advanced => {}
            Progress::Admitted => break,
            other => panic!("test startup did not admit: {other:?}"),
        }
    }
    let core = startup.store().expect("admitted core store");
    if let Some(proof) = core.first_start() {
        proof
            .freeze(Vec::new())
            .await
            .expect("freeze an empty plan");
        proof.publish().await.expect("publish the first start");
    }
    core
}

fn latch() -> Arc<MoneyLatch> {
    MoneyLatch::new(1_000_000, Instant::now())
}

async fn open(store: &Arc<CoreStore>, node: u64) -> MoneyWriter {
    MoneyWriter::open(Arc::clone(store), node, latch())
        .await
        .expect("a fresh node opens")
}

async fn open_again(store: &Arc<CoreStore>, node: u64) -> Result<MoneyWriter, MoneyCommitError> {
    MoneyWriter::open(Arc::clone(store), node, latch()).await
}

/// Every tail gets a handle unique in the test binary.
fn ids(tails: &[MoneyTail]) -> Vec<(TailId, MoneyTail)> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    tails
        .iter()
        .map(|tail| (TailId(NEXT.fetch_add(1, Ordering::Relaxed)), tail.clone()))
        .collect()
}

fn key(segment: Segment) -> CellKey {
    CellKey {
        bucket: BUCKET.into(),
        window: WINDOW,
        segment,
    }
}

fn dated() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
}

/// One finished unit: one request, `widgets` micro-widgets (undated), one micro-gadget (dated).
fn unit(widgets: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(key(Segment::Requests), 1).unwrap();
    tail.add_cell(
        key(Segment::Unit {
            lane: LANE.into(),
            unit: "widgets".into(),
            era: None,
        }),
        widgets,
    )
    .unwrap();
    tail.add_cell(
        key(Segment::Unit {
            lane: LANE.into(),
            unit: "gadgets".into(),
            era: dated(),
        }),
        1,
    )
    .unwrap();
    tail
}

/// A unit counting only `micros` of one widget kind.
fn only(kind: &str, micros: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(
        key(Segment::Unit {
            lane: LANE.into(),
            unit: kind.into(),
            era: None,
        }),
        micros,
    )
    .unwrap();
    tail
}

/// A unit whose `kinds` widget kinds (each named with `name_len` bytes) no other unit counts.
fn spread_with(i: usize, kinds: usize, name_len: usize) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(key(Segment::Requests), 1).unwrap();
    for kind in 0..kinds {
        let mut name = format!("widget-{i}-{kind}-");
        while name.len() < name_len {
            name.push('w');
        }
        tail.add_cell(
            key(Segment::Unit {
                lane: LANE.into(),
                unit: name,
                era: None,
            }),
            1_000_000,
        )
        .unwrap();
    }
    tail
}

/// A unit whose three widget kinds no other unit counts: every such unit adds three rows.
fn spread(i: usize) -> MoneyTail {
    spread_with(i, 3, 0)
}

/// What the Store holds for the bucket, summed across every node.
async fn stored(store: &CoreStore) -> BTreeMap<UsageCell, i128> {
    read_bucket(store, BUCKET, WINDOW)
        .await
        .expect("the store reads the bucket's node rows")
        .sum()
        .expect("the rows sum")
}

/// What `tails` sum to, each exactly once.
fn expected<'a>(tails: impl Iterator<Item = &'a MoneyTail>) -> BTreeMap<UsageCell, i128> {
    let batch = fold(tails).expect("the tails fold");
    batch
        .cells()
        .map(|(key, net)| (usage_cell(key), net))
        .collect()
}

async fn watermark_of(store: &CoreStore, node: u64) -> Option<Watermark> {
    read_watermark(store, node)
        .await
        .expect("the watermark reads")
}

/// The watermark a sent candidate writes.
fn written_watermark(candidate: &PreparedCandidate, node: u64) -> Option<Watermark> {
    let at = watermark_address(node).unwrap();
    let seal = crate::seal::lend();
    candidate
        .candidate()
        .mutations
        .iter()
        .find_map(|mutation| match mutation {
            Mutation::Put { address, value } if *address == at => {
                Watermark::decode(node, value.expose(&seal))
            }
            _ => None,
        })
}

/// The candidate's predicates: (address, expected bytes or `None` for Absent).
fn predicates(candidate: &PreparedCandidate) -> Vec<(Address, Option<Vec<u8>>)> {
    let seal = crate::seal::lend();
    candidate
        .candidate()
        .predicates
        .iter()
        .map(|predicate| {
            let expected = match &predicate.expected {
                ExpectedValue::Absent => None,
                ExpectedValue::Exact(bytes) => Some(bytes.expose(&seal).clone()),
            };
            (predicate.address.clone(), expected)
        })
        .collect()
}

/// The candidate's Puts, as plain bytes.
fn puts(candidate: &PreparedCandidate) -> Vec<(Address, Vec<u8>)> {
    let seal = crate::seal::lend();
    candidate
        .candidate()
        .mutations
        .iter()
        .map(|mutation| match mutation {
            Mutation::Put { address, value } => (address.clone(), value.expose(&seal).clone()),
            other => panic!("a money candidate writes Puts only, not {other:?}"),
        })
        .collect()
}

/// The guard of a batch that follows `watermark`.
fn guarded_by(node: u64, watermark: Watermark) -> Vec<(Address, Option<Vec<u8>>)> {
    vec![(
        watermark_address(node).unwrap(),
        Some(watermark.encode(node)),
    )]
}

/// Tick until the writer holds nothing (or fail): every outcome, in order.
async fn settle(money: &mut MoneyWriter, first: Vec<(TailId, MoneyTail)>) -> Vec<TickOutcome> {
    let mut outcomes = vec![money.tick(first).await];
    while money.pending() > 0 || outcomes.last().unwrap().end != TickEnd::Applied {
        assert!(
            outcomes.len() < TICKS_TO_SETTLE,
            "the writer settles: {outcomes:?}"
        );
        assert!(!outcomes.last().unwrap().terminal(), "{outcomes:?}");
        outcomes.push(money.tick(Vec::new()).await);
    }
    outcomes
}

/// Every handle each outcome reports committed, in order.
fn committed(outcomes: &[TickOutcome]) -> Vec<TailId> {
    outcomes
        .iter()
        .flat_map(|outcome| outcome.committed.iter().copied())
        .collect()
}

/// A lost ack after the batch committed: the IDENTICAL retained candidate is re-driven (same
/// attempt id, same bytes), the Store answers its replay, and the money applies once. Tails that
/// arrive during the doubt never change the retained candidate: they ride the next batch.
#[tokio::test]
async fn a_lost_ack_applies_the_money_batch_once() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 11).await;
    let taken = money.watermark();
    assert_eq!(taken.seq, 0, "open takes the node at sequence 0");
    let first: Vec<MoneyTail> = (0..3).map(|i| unit(1_500_000 + i)).collect();
    faults.lose_reply.store(true, Ordering::SeqCst);
    let from = faults.commits();
    let doubt = money.tick(ids(&first)).await;
    assert!(
        matches!(doubt.end, TickEnd::Uncertain(_)),
        "a lost reply is not applied: {doubt:?}"
    );
    assert_eq!(doubt.chunks, 0);
    assert!(
        doubt.committed.is_empty(),
        "no tail learns of a commit in doubt"
    );
    assert!(matches!(doubt.pass(), FlushPass::Unavailable(_)));
    assert_eq!(
        money.own(),
        &OwnTotals::default(),
        "nothing adopted in doubt"
    );
    assert_eq!(money.watermark(), taken);
    assert_eq!(money.pending(), 3, "the tails stay held");
    let later = unit(2_000_000);
    let settled = money.tick(ids(std::slice::from_ref(&later))).await;
    assert_eq!(settled.end, TickEnd::Applied, "{settled:?}");
    assert_eq!(settled.pass(), FlushPass::Applied);
    assert_eq!(
        settled.chunks, 2,
        "the retained batch, then the new tail's batch"
    );
    assert_eq!(settled.committed.len(), 4);
    let sent = faults.sent_since(from);
    assert_eq!(sent.len(), 3);
    assert_eq!(
        sent[0].candidate().id,
        sent[1].candidate().id,
        "the re-drive is the retained attempt"
    );
    assert_eq!(
        sent[0].fingerprint(),
        sent[1].fingerprint(),
        "identical bytes"
    );
    assert_ne!(sent[2].candidate().id, sent[0].candidate().id);
    let all: Vec<MoneyTail> = first.iter().cloned().chain([later]).collect();
    assert_eq!(stored(&store).await, expected(all.iter()), "applied once");
    let watermark = watermark_of(&store, 11).await.expect("a watermark");
    assert_eq!(watermark.seq, 2);
    assert_eq!(watermark, money.watermark());
    assert_eq!(money.pending(), 0);
}

/// The process dies after its batch committed and before the ack was processed: the money is in
/// the Store once; the restarted process is a FRESH node that never resends; the dead node's id
/// cannot be reopened.
#[tokio::test]
async fn a_kill_after_commit_before_ack_bills_once() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let held: Vec<MoneyTail> = (0..4).map(|i| unit(700_000 + i)).collect();
    {
        let mut money = open(&store, 21).await;
        faults.lose_reply.store(true, Ordering::SeqCst);
        let doubt = money.tick(ids(&held)).await;
        assert!(matches!(doubt.end, TickEnd::Uncertain(_)), "{doubt:?}");
        // Killed here: the writer and its retained attempt die with the process.
    }
    let restarted = writer(&faults).await;
    assert!(
        matches!(
            open_again(&restarted, 21).await,
            Err(MoneyCommitError::NotFresh)
        ),
        "a restart never reuses a node that committed"
    );
    let mut fresh = open(&restarted, 22).await;
    let from = faults.commits();
    let idle = fresh.tick(Vec::new()).await;
    assert_eq!(idle.end, TickEnd::Applied);
    assert_eq!(idle.chunks, 0);
    assert_eq!(faults.commits(), from, "the fresh node resends nothing");
    assert_eq!(
        stored(&restarted).await,
        expected(held.iter()),
        "billed once"
    );
    assert_eq!(watermark_of(&restarted, 21).await.map(|w| w.seq), Some(1));
    assert_eq!(watermark_of(&restarted, 22).await.map(|w| w.seq), Some(0));
}

/// A writer taken over by a successor is fenced by the store's writer fence: its batch applies
/// nothing, it reports Fenced (B6 `FlushPass::Fenced`) and never sends again.
#[tokio::test]
async fn a_zombie_writer_is_fenced() {
    let faults = Faults::new(None);
    let first = writer(&faults).await;
    let mut zombie = open(&first, 31).await;
    let before = unit(1_000_000);
    assert_eq!(
        zombie.tick(ids(std::slice::from_ref(&before))).await.end,
        TickEnd::Applied
    );
    let successor = writer(&faults).await;
    take_over(&successor, first.authority().expect("the first writer"))
        .await
        .expect("the successor takes the first writer over");
    let fenced = zombie.tick(ids(&[unit(9_000_000)])).await;
    assert!(
        matches!(fenced.end, TickEnd::Fenced(_)),
        "the zombie is fenced: {fenced:?}"
    );
    assert!(matches!(fenced.pass(), FlushPass::Fenced(_)));
    assert!(fenced.terminal());
    assert_eq!(fenced.chunks, 0);
    let from = faults.attempts();
    let again = zombie.tick(ids(&[unit(3)])).await;
    assert!(matches!(again.end, TickEnd::Fenced(_)), "sticky: {again:?}");
    assert_eq!(faults.attempts(), from, "a fenced writer never sends again");
    assert_eq!(
        stored(&successor).await,
        expected([before].iter()),
        "nothing of the zombie's later batch applied"
    );
    assert_eq!(watermark_of(&successor, 31).await.map(|w| w.seq), Some(1));
}

/// Two nodes on one bucket, 1,000 ticks (a third concurrent, the rest sequential in alternating
/// order): zero conflicts, one commit per node per tick, and the fleet sum is exact (fractions and
/// a dated era included). The candidates carry no predicate another node can make false.
#[tokio::test]
async fn two_nodes_on_one_bucket_for_1000_ticks_have_zero_conflicts_and_an_exact_sum() {
    const TICKS: u64 = 1_000;
    let faults = Faults::new(None);
    let left_store = writer(&faults).await;
    let right_store = writer(&faults).await;
    let mut left = open(&left_store, 41).await;
    let mut right = open(&right_store, 42).await;
    let from = faults.commits();
    let one = unit(250_000);
    for tick in 0..TICKS {
        let (a, b) = match tick % 3 {
            0 => tokio::join!(
                left.tick(ids(std::slice::from_ref(&one))),
                right.tick(ids(std::slice::from_ref(&one)))
            ),
            1 => {
                let a = left.tick(ids(std::slice::from_ref(&one))).await;
                (a, right.tick(ids(std::slice::from_ref(&one))).await)
            }
            _ => {
                let b = right.tick(ids(std::slice::from_ref(&one))).await;
                (left.tick(ids(std::slice::from_ref(&one))).await, b)
            }
        };
        assert_eq!((a.end, a.chunks), (TickEnd::Applied, 1), "tick {tick}");
        assert_eq!((b.end, b.chunks), (TickEnd::Applied, 1), "tick {tick}");
    }
    assert_eq!(left.stats().conflicts, 0);
    assert_eq!(right.stats().conflicts, 0);
    assert_eq!(left.stats().watermark_reads, 0, "no read on the happy path");
    assert_eq!(faults.commits() - from, usize::try_from(2 * TICKS).unwrap());
    let total = i128::from(2 * TICKS);
    let sum = stored(&left_store).await;
    for (cell, per_unit) in expected([one].iter()) {
        assert_eq!(sum.get(&cell), Some(&(per_unit * total)), "{cell:?}");
    }
    assert_eq!(sum.len(), 3);
    let read = read_bucket(&left_store, BUCKET, WINDOW).await.unwrap();
    for (node, money) in [(41, &left), (42, &right)] {
        assert_eq!(
            watermark_of(&left_store, node).await.map(|w| w.seq),
            Some(TICKS)
        );
        assert_eq!(read.own(node), money.own().usage);
    }
    for candidate in faults.sent_since(from) {
        let guards = predicates(&candidate);
        assert_eq!(guards.len(), 1, "the watermark is the only data predicate");
        assert_eq!(guards[0].0.namespace, MONEY_WATERMARK.0);
    }
}

/// With audit on and its destination stalled (an audit commit that never answers, on the same
/// Store), money's own batch still commits: the money writer never waits on, reads or attaches
/// to the audit candidate, and its candidate carries no audit row.
#[tokio::test]
async fn a_money_batch_never_waits_on_the_audit_destination() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 51).await;
    let taken = money.watermark();
    let line = Address {
        namespace: AUDIT,
        key: b"line-1".to_vec(),
    };
    let audit = PreparedCandidate::new(Candidate {
        id: store.next_id().expect("the audit flusher stamps"),
        codec: CANDIDATE_VERSION,
        predicates: vec![Predicate {
            address: line.clone(),
            expected: ExpectedValue::Absent,
        }],
        mutations: vec![Mutation::Put {
            address: line,
            value: Secret::new(b"a signed audit line".to_vec()),
        }],
        time: None,
        result: Secret::new(Vec::new()),
    })
    .expect("a valid audit candidate");
    faults.never_answer.store(true, Ordering::SeqCst);
    let from = faults.commits();
    let audit_flush = store.submit(audit);
    tokio::pin!(audit_flush);
    let held: Vec<MoneyTail> = (0..5).map(|i| unit(10 + i)).collect();
    let money_tick = tokio::time::timeout(PATIENCE, money.tick(ids(&held)));
    tokio::pin!(money_tick);
    let outcome = tokio::select! {
        biased;
        answered = &mut audit_flush => panic!("the stalled audit destination answered: {answered:?}"),
        outcome = &mut money_tick => outcome.expect("money commits while audit is stalled"),
    };
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut audit_flush)
            .await
            .is_err(),
        "the audit destination is still stalled"
    );
    let sent = faults.sent_since(from);
    assert_eq!(
        sent.len(),
        2,
        "the stalled audit commit, then money's batch"
    );
    let money_candidate = &sent[1];
    for (address, _) in puts(money_candidate) {
        assert_ne!(address.namespace, AUDIT, "money writes no audit row");
    }
    assert_eq!(
        predicates(money_candidate),
        guarded_by(51, taken),
        "money's only guard is its own watermark: nothing of the audit candidate"
    );
    assert_eq!(stored(&store).await, expected(held.iter()));
}

/// A tick larger than the store's one request bound commits as consecutive candidates, each its
/// own atomic batch guarded by the previous watermark and advancing it by exactly one.
#[tokio::test]
async fn a_large_tick_commits_as_consecutive_chunks_each_advancing_the_watermark() {
    // M16 lowering: room 32 KiB -> 32 rows, 16 KiB of row bytes per candidate.
    let faults = Faults::new(Some(96 * 1024));
    let store = writer(&faults).await;
    let mut money = open(&store, 61).await;
    let taken = money.watermark();
    let held: Vec<MoneyTail> = (0..40).map(spread).collect();
    let tagged = ids(&held);
    let from = faults.commits();
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(outcome.chunks >= 3, "split into chunks: {outcome:?}");
    assert_eq!(
        outcome.committed,
        tagged.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    let sent = faults.sent_since(from);
    assert_eq!(
        sent.len(),
        outcome.chunks as usize,
        "one store commit per chunk"
    );
    let mut previous = taken;
    let mut previous_bytes = Some(taken.encode(61));
    for (index, candidate) in sent.iter().enumerate() {
        let guards = predicates(candidate);
        assert_eq!(guards.len(), 1);
        assert_eq!(
            guards[0].1, previous_bytes,
            "chunk {index} is guarded by the previous watermark"
        );
        let written = written_watermark(candidate, 61).expect("each chunk writes W");
        assert_eq!(
            written.seq,
            index as u64 + 1,
            "each chunk advances W by one"
        );
        assert!(puts(candidate).len() <= 32, "rows within the lowered bound");
        previous = written;
        previous_bytes = Some(written.encode(61));
    }
    assert_eq!(watermark_of(&store, 61).await, Some(previous));
    assert_eq!(stored(&store).await, expected(held.iter()));
}

/// The store stops taking commits after two chunks of a large tick, and the process dies: the
/// Store holds exactly the committed chunks (their tails, once; their watermark), and a restarted
/// fresh node adds nothing to them.
#[tokio::test]
async fn a_crash_between_chunks_leaves_exactly_the_committed_chunks() {
    let faults = Faults::new(Some(96 * 1024));
    let store = writer(&faults).await;
    let held: Vec<MoneyTail> = (0..40).map(spread).collect();
    let committed = {
        let mut money = open(&store, 71).await;
        *faults.allow.lock().unwrap() = Some(2);
        let outcome = money.tick(ids(&held)).await;
        assert!(matches!(outcome.end, TickEnd::Uncertain(_)), "{outcome:?}");
        assert_eq!(outcome.chunks, 2);
        let committed = outcome.committed.len();
        assert!(committed > 0 && committed < held.len());
        assert_eq!(money.pending(), held.len() - committed);
        committed
        // Crash here.
    };
    *faults.allow.lock().unwrap() = None;
    assert_eq!(
        stored(&store).await,
        expected(held[..committed].iter()),
        "exactly the committed chunks"
    );
    assert_eq!(watermark_of(&store, 71).await.map(|w| w.seq), Some(2));
    let restarted = writer(&faults).await;
    let mut fresh = open(&restarted, 72).await;
    assert_eq!(fresh.tick(Vec::new()).await.end, TickEnd::Applied);
    assert_eq!(stored(&restarted).await, expected(held[..committed].iter()));
}

/// After a restart the new process is a fresh node: it takes its OWN watermark at sequence 0, its
/// first batch is guarded by exactly that take and lands at sequence 1, and the old node's rows and
/// watermark are untouched. (Expectation changed with designer 1's point 4: the take replaces the
/// first batch's `Absent`.)
#[tokio::test]
async fn a_fresh_node_after_restart_starts_its_own_watermark() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let old: Vec<MoneyTail> = (0..3).map(|i| unit(100 + i)).collect();
    let (old_watermark, old_rows) = {
        let mut money = open(&store, 81).await;
        for tail in &old {
            assert_eq!(
                money.tick(ids(std::slice::from_ref(tail))).await.end,
                TickEnd::Applied
            );
        }
        (money.watermark(), money.own().usage.clone())
    };
    assert_eq!(old_watermark.seq, 3);
    let restarted = writer(&faults).await;
    assert!(matches!(
        open_again(&restarted, 81).await,
        Err(MoneyCommitError::NotFresh)
    ));
    let mut fresh = open(&restarted, 82).await;
    let taken = fresh.watermark();
    assert_eq!(taken.seq, 0);
    assert_eq!(watermark_of(&restarted, 82).await, Some(taken));
    let from = faults.commits();
    let new = unit(5_000);
    assert_eq!(
        fresh.tick(ids(std::slice::from_ref(&new))).await.end,
        TickEnd::Applied
    );
    let sent = faults.sent_since(from);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        predicates(&sent[0]),
        guarded_by(82, taken),
        "a fresh node's first batch: its own take"
    );
    assert_eq!(fresh.watermark().seq, 1);
    assert_eq!(
        watermark_of(&restarted, 81).await,
        Some(old_watermark),
        "untouched"
    );
    let read = read_bucket(&restarted, BUCKET, WINDOW).await.unwrap();
    assert_eq!(read.own(81), old_rows);
    let all: Vec<MoneyTail> = old.iter().cloned().chain([new]).collect();
    assert_eq!(stored(&restarted).await, expected(all.iter()));
}

/// The store commits per tick do not grow with the request rate: 10 and 1,000 finished units per
/// tick both cost one commit per tick (the batch is the fold, not the units).
#[tokio::test]
async fn commits_per_tick_is_constant_at_two_request_rates() {
    const TICKS: usize = 20;
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut per_tick = Vec::new();
    for (node, rate) in [(91u64, 10usize), (92, 1_000)] {
        let mut money = open(&store, node).await;
        let from = faults.commits();
        let tails: Vec<MoneyTail> = (0..rate).map(|_| unit(1_000)).collect();
        for _ in 0..TICKS {
            let outcome = money.tick(ids(&tails)).await;
            assert_eq!(outcome.end, TickEnd::Applied);
            assert_eq!(outcome.committed.len(), rate);
        }
        per_tick.push((faults.commits() - from) / TICKS);
        assert_eq!(money.watermark().seq, TICKS as u64);
    }
    assert_eq!(per_tick, vec![1, 1], "one commit per tick at both rates");
}

/// Ruling 4: a send that applied nothing is rebuilt (same rows, a NEW attempt id) only after the
/// watermark was read unchanged, and never in the tick whose send applied nothing.
#[tokio::test]
async fn a_send_that_applied_nothing_is_rebuilt_only_after_the_watermark_read_unchanged() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 101).await;
    faults.refuse.store(true, Ordering::SeqCst);
    let held = vec![unit(42), unit(43)];
    let refused = money.tick(ids(&held)).await;
    assert!(matches!(refused.end, TickEnd::Uncertain(_)), "{refused:?}");
    assert_eq!(
        money.stats().sends,
        1,
        "one send per tick after it applied nothing"
    );
    assert_eq!(money.stats().watermark_reads, 0);
    faults.refuse.store(false, Ordering::SeqCst);
    let from = faults.commits();
    let rebuilt = money.tick(Vec::new()).await;
    assert_eq!(rebuilt.end, TickEnd::Applied, "{rebuilt:?}");
    assert_eq!(
        money.stats().watermark_reads,
        1,
        "W was read before the rebuild"
    );
    let first = faults.refused.lock().unwrap()[0].clone();
    let sent = faults.sent_since(from);
    assert_eq!(sent.len(), 1);
    assert_ne!(
        sent[0].candidate().id,
        first.candidate().id,
        "a new attempt id"
    );
    assert_eq!(puts(&sent[0]), puts(&first), "the same rows");
    assert_eq!(predicates(&sent[0]), predicates(&first));
    assert_eq!(stored(&store).await, expected(held.iter()));
}

/// A watermark that is not this node's own (written behind its back) refuses the writer: TERMINAL
/// (B6 `FlushPass::Fenced`, never `Unavailable`), paged, and never sent again. Replaces the
/// three-writers-of-one-id fixture, which the fresh-node take now refuses at open.
#[tokio::test]
async fn a_foreign_watermark_refuses_the_writer_terminally_and_it_never_sends_again() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 111).await;
    let foreign = Watermark {
        seq: 5,
        digest: [7; 32],
    };
    let at = watermark_address(111).unwrap();
    let overwrite = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: vec![Mutation::Put {
            address: at,
            value: Secret::new(foreign.encode(111)),
        }],
        time: None,
        result: Secret::new(Vec::new()),
    })
    .unwrap();
    store.submit(overwrite).await.unwrap();
    let refused = money.tick(ids(&[unit(8)])).await;
    assert!(matches!(refused.end, TickEnd::Refused(_)), "{refused:?}");
    assert!(refused.terminal());
    assert!(
        matches!(refused.pass(), FlushPass::Fenced(_)),
        "a refused writer is terminal, never Unavailable"
    );
    let sends = money.stats().sends;
    let again = money.tick(ids(&[unit(9)])).await;
    assert!(matches!(again.end, TickEnd::Refused(_)));
    assert_eq!(
        money.stats().sends,
        sends,
        "a refused writer never sends again"
    );
    assert_eq!(stored(&store).await, BTreeMap::new());
    assert_eq!(
        watermark_of(&store, 111).await,
        Some(foreign),
        "never overwritten"
    );
}

/// Designer 1 point 4: a double-started node id is refused at open (the fresh-node take), from the
/// same process or another; the first writer keeps committing and nothing is lost or doubled.
#[tokio::test]
async fn a_double_started_node_id_is_refused_at_open() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let other_process = writer(&faults).await;
    let mut first = open(&store, 121).await;
    assert!(matches!(
        open_again(&store, 121).await,
        Err(MoneyCommitError::NotFresh)
    ));
    assert!(matches!(
        open_again(&other_process, 121).await,
        Err(MoneyCommitError::NotFresh)
    ));
    assert!(matches!(
        open_again(&store, 0).await,
        Err(MoneyCommitError::NodeZero)
    ));
    let held = vec![unit(7), unit(8)];
    assert_eq!(first.tick(ids(&held)).await.end, TickEnd::Applied);
    assert_eq!(stored(&store).await, expected(held.iter()));
    assert_eq!(watermark_of(&store, 121).await.map(|w| w.seq), Some(1));
}

/// Designer 1 point 1: every tail learns that ITS batch committed: a tail with no money at once, the
/// rest with the chunk that carried them, nothing reported for a batch in doubt.
#[tokio::test]
async fn every_tail_learns_that_its_own_batch_committed() {
    let faults = Faults::new(Some(96 * 1024));
    let store = writer(&faults).await;
    let mut money = open(&store, 131).await;
    let mut held: Vec<MoneyTail> = (0..30).map(spread).collect();
    held.insert(3, MoneyTail::new());
    let tagged = ids(&held);
    let empty = tagged[3].0;
    faults.lose_reply.store(true, Ordering::SeqCst);
    let doubt = money.tick(tagged.clone()).await;
    assert!(matches!(doubt.end, TickEnd::Uncertain(_)), "{doubt:?}");
    assert_eq!(doubt.committed, vec![empty], "only the tail with no money");
    let outcomes = settle(&mut money, Vec::new()).await;
    assert!(outcomes.iter().map(|o| o.chunks).sum::<u32>() >= 2);
    let mut all = doubt.committed.clone();
    all.extend(committed(&outcomes));
    let mut want: Vec<TailId> = tagged.iter().map(|(id, _)| *id).collect();
    want.sort();
    all.sort();
    assert_eq!(all, want, "every tail exactly once");
    assert_eq!(stored(&store).await, expected(held.iter()));
}

/// SubmitResult::Busy (another caller drives the retained attempt): the writer keeps the IDENTICAL
/// attempt and re-drives it later; the money applies once.
#[tokio::test]
async fn a_busy_attempt_is_redriven_identically_and_applies_once() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 141).await;
    let held = vec![unit(11), unit(12)];
    faults.lose_reply.store(true, Ordering::SeqCst);
    let doubt = money.tick(ids(&held)).await;
    assert!(matches!(doubt.end, TickEnd::Uncertain(_)));
    let retained = money
        .in_flight()
        .expect("the uncertain attempt is retained");
    faults.never_answer.store(true, Ordering::SeqCst);
    // Boxed, not `tokio::pin!`: the pinned stack future outlives `drop` of its `Pin<&mut _>`,
    // so the other driver would still hold the attempt at the settling tick.
    let mut other_driver = Box::pin(store.retry(retained));
    let busy = tokio::select! {
        biased;
        answered = &mut other_driver => panic!("the other driver answered: {answered:?}"),
        outcome = money.tick(Vec::new()) => outcome,
    };
    assert!(matches!(busy.end, TickEnd::Uncertain(_)), "{busy:?}");
    assert_eq!(
        money.in_flight(),
        Some(retained),
        "the same attempt is kept"
    );
    drop(other_driver);
    let settled = money.tick(Vec::new()).await;
    assert_eq!(settled.end, TickEnd::Applied, "{settled:?}");
    assert_eq!(settled.committed.len(), 2);
    assert_eq!(stored(&store).await, expected(held.iter()), "applied once");
    assert_eq!(watermark_of(&store, 141).await.map(|w| w.seq), Some(1));
}

/// Designer 1 point 2: a store that accepts less than it declares refuses the batch for size; the
/// writer halves it (and keeps halving) until it fits: everything commits once, nothing is
/// refused, and the halving is undone after the batches commit.
#[tokio::test]
async fn a_chunk_the_store_refuses_for_size_is_halved_and_everything_commits_once() {
    let faults = Faults::new(Some(256 * 1024));
    faults.accept.store(24 * 1024, Ordering::SeqCst);
    let store = writer(&faults).await;
    let mut money = open(&store, 151).await;
    let held: Vec<MoneyTail> = (0..40).map(|i| spread_with(i, 3, 200)).collect();
    let tagged = ids(&held);
    let outcomes = settle(&mut money, tagged.clone()).await;
    assert!(money.stats().halvings >= 1, "{:?}", money.stats());
    assert!(outcomes.iter().all(|o| o.refused.is_empty()));
    let mut all = committed(&outcomes);
    all.sort();
    let mut want: Vec<TailId> = tagged.iter().map(|(id, _)| *id).collect();
    want.sort();
    assert_eq!(all, want);
    assert_eq!(stored(&store).await, expected(held.iter()));
}

/// Designer 1 point 2: one tail that alone encodes over the store's bound (checked against the
/// REAL encoding before it is sent) is refused alone, counted and reported; the rest commit.
#[tokio::test]
async fn a_tail_that_alone_encodes_over_the_bound_is_refused_alone_and_the_rest_commit() {
    let faults = Faults::new(Some(80 * 1024));
    let store = writer(&faults).await;
    let mut money = open(&store, 161).await;
    let huge = spread_with(1, 100, 1_000);
    let small = [unit(3), unit(4)];
    let tagged = ids(&[huge, small[0].clone(), small[1].clone()]);
    let from = faults.attempts();
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert_eq!(outcome.refused, vec![(tagged[0].0, Refusal::TooLarge)]);
    assert_eq!(outcome.committed, vec![tagged[1].0, tagged[2].0]);
    assert_eq!(money.stats().refused_tails, 1);
    assert_eq!(
        faults.attempts() - from,
        1,
        "the oversized batch is never sent"
    );
    assert_eq!(stored(&store).await, expected(small.iter()));
}

/// Designer 1 point 2: a tail whose total would leave the exact range is refused ALONE; the writer
/// is not stuck and the next tail commits.
#[tokio::test]
async fn a_tail_whose_total_overflows_is_refused_alone_and_the_writer_keeps_moving() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 171).await;
    let near = only("widgets", i128::MAX - 10);
    let over = only("widgets", 100);
    let fine = only("widgets", 5);
    let tagged = ids(&[near.clone(), over, fine.clone()]);
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(!outcome.terminal());
    assert_eq!(outcome.refused.len(), 1);
    assert_eq!(outcome.refused[0].0, tagged[1].0);
    assert!(matches!(outcome.refused[0].1, Refusal::Overflow(_)));
    assert_eq!(outcome.committed, vec![tagged[0].0, tagged[2].0]);
    assert_eq!(money.stats().refused_tails, 1);
    assert_eq!(stored(&store).await, expected([near, fine].iter()));
}

/// Section 4 point 1: receipt rows ride the money candidate (`Absent`), commit with it, and a rider
/// whose row is already stored leaves the batch with what was read (its owner judges it) while the
/// node's money commits without it.
#[tokio::test]
async fn a_receipt_rider_commits_in_the_money_batch_and_a_conflicted_one_leaves_it() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 181).await;
    let receipt = Address {
        namespace: RECEIPT,
        key: b"run-1".to_vec(),
    };
    let rider = |id: u64, body: &[u8], widgets: i128| Rider {
        id: RiderId(RUN_RIDER_IDS | id),
        kind: RiderKind::Receipt,
        predicates: vec![(receipt.clone(), Expect::Absent)],
        puts: vec![(receipt.clone(), Secret::new(body.to_vec()))],
        money: Some(only("run-widgets", widgets)),
    };
    money.ride(rider(1, b"receipt one", 40));
    let first = vec![unit(1)];
    let from = faults.commits();
    let outcome = money.tick(ids(&first)).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert_eq!(
        outcome.riders,
        vec![RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 1))]
    );
    let sent = faults.sent_since(from);
    assert_eq!(sent.len(), 1, "the rider rode the money batch");
    assert!(predicates(&sent[0]).contains(&(receipt.clone(), None)));
    // The same run's receipt again (another poll): its Absent fails; it leaves the batch.
    money.ride(rider(2, b"receipt two", 1_000));
    let second = vec![unit(2)];
    let outcome = money.tick(ids(&second)).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert_eq!(
        outcome.riders,
        vec![RiderEnd::Conflicted {
            id: RiderId(RUN_RIDER_IDS | 2),
            seen: vec![Some(b"receipt one".to_vec())],
        }]
    );
    assert_eq!(
        outcome.committed.len(),
        1,
        "the node's money commits without it"
    );
    let run_money = vec![only("run-widgets", 40)];
    let all: Vec<MoneyTail> = first
        .iter()
        .chain(&second)
        .chain(&run_money)
        .cloned()
        .collect();
    assert_eq!(
        stored(&store).await,
        expected(all.iter()),
        "the conflicted rider's money is not billed"
    );
}

/// Section 4 point 5: the one limit function max(2 s, 3 x interval).
#[test]
fn the_stall_limit_is_max_two_seconds_or_three_intervals() {
    assert_eq!(
        stall_limit(Duration::from_millis(100)),
        Duration::from_secs(2)
    );
    assert_eq!(stall_limit(Duration::from_secs(1)), Duration::from_secs(3));
    let start = Instant::now();
    let latch = MoneyLatch::new(10, start);
    assert_eq!(latch.limit(), Duration::from_secs(2));
    // A config apply publishes a 5 s interval (here: a building scope on this thread).
    let _reloaded =
        crate::config::limits::BuildScope::enter(&crate::config::limits::LimitsResolved {
            usage_flush_interval_ms: 5_000,
            ..crate::config::limits::LimitsResolved::default()
        });
    assert_eq!(
        latch.limit(),
        Duration::from_secs(15),
        "derived at each check"
    );
}

/// The latch stalls past the limit while money is UNSAVED and no batch committed since the later
/// of the oldest unsaved stamp and the last commit (designer 1A point 2a, ruled: an idle latch with
/// nothing unsaved never stalls), refusing money-bearing requests, counted; the next committed
/// batch clears it. Computed from atomics alone: nothing but the checks runs (2b).
#[test]
fn the_money_latch_stalls_past_the_limit_and_clears_on_the_next_commit() {
    let start = Instant::now();
    let latch = MoneyLatch::new(10, start);
    assert!(
        !latch.observe(start + Duration::from_millis(9_000)),
        "nothing unsaved: an idle node never stalls"
    );
    latch.unsaved(start + Duration::from_millis(9_000));
    assert!(!latch.observe(start + Duration::from_millis(10_900)));
    assert!(latch.admit());
    assert!(
        latch.observe(start + Duration::from_millis(11_100)),
        "measured from the oldest unsaved tail, not from the latch's birth"
    );
    assert!(latch.stalled());
    assert!(
        !latch.admit(),
        "a stalled latch refuses money-bearing requests"
    );
    assert_eq!(latch.refused(), 1);
    latch.writer_holds(start + Duration::from_millis(11_150));
    latch.committed(start + Duration::from_millis(11_200));
    assert!(!latch.stalled());
    assert!(latch.admit());
    assert!(
        !latch.observe(start + Duration::from_millis(13_000)),
        "the clock restarts at the last commit"
    );
    assert!(latch.observe(start + Duration::from_millis(13_300)));
}

/// The outbox is bounded by a FLAG the flusher sets from its own count (designer 1A point 7,
/// ruled): the request path reads the flag only; past the bound a request is refused, counted; a
/// committed (or refused) tail returns its place.
#[test]
fn the_outbox_bound_refuses_past_it_and_counts() {
    let latch = MoneyLatch::new(2, Instant::now());
    latch.publish_outbox(1);
    assert!(latch.admit());
    latch.publish_outbox(2);
    assert!(!latch.admit(), "the bound is reached");
    assert_eq!(latch.refused(), 1);
    assert_eq!(latch.held(), 2);
    latch.release(1);
    assert!(latch.admit());
    latch.release(5);
    assert_eq!(latch.held(), 0, "never below zero");
}

/// The writer drives its own latch: a store that commits nothing stalls it after the limit (the
/// writer's own check after a failed tick), and the next committed batch clears it and returns
/// every outbox place.
#[tokio::test]
async fn a_store_that_commits_nothing_stalls_the_money_latch_and_the_next_commit_clears_it() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let start = Instant::now();
    let latch = MoneyLatch::new(8, start);
    let mut money = MoneyWriter::open(Arc::clone(&store), 191, Arc::clone(&latch))
        .await
        .unwrap();
    assert!(latch.admit() && latch.admit());
    faults.refuse.store(true, Ordering::SeqCst);
    let held = vec![unit(1), unit(2)];
    assert!(matches!(
        money.tick(ids(&held)).await.end,
        TickEnd::Uncertain(_)
    ));
    assert!(
        latch.observe(Instant::now() + Duration::from_secs(3)),
        "no committed money batch past the limit"
    );
    assert!(!latch.admit(), "money-bearing requests are refused");
    faults.refuse.store(false, Ordering::SeqCst);
    assert_eq!(money.tick(Vec::new()).await.end, TickEnd::Applied);
    assert!(
        !latch.stalled(),
        "the next committed batch clears the latch"
    );
    assert_eq!(latch.held(), 0, "every committed tail returned its place");
    assert_eq!(stored(&store).await, expected(held.iter()));
}

/// The store layer's own ATTEMPT TIMEOUT fires while a money commit is parked (SWF's hang case):
/// the outcome is unknown, so the writer re-sends the IDENTICAL retained attempt (same attempt id,
/// same candidate bytes; ruling 4), never a rebuild, and the batch applies exactly once.
#[tokio::test]
async fn an_attempt_timeout_while_parked_resends_the_identical_attempt_and_applies_once() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 201).await;
    let held = vec![unit(21), unit(22)];
    faults.pause(true);
    *faults.attempt_timeout.lock().unwrap() = Some(Duration::from_millis(50));
    let from = faults.commits();
    let parked = tokio::time::timeout(PATIENCE, money.tick(ids(&held)))
        .await
        .expect("the attempt timeout answers");
    assert!(matches!(parked.end, TickEnd::Uncertain(_)), "{parked:?}");
    assert!(parked.committed.is_empty());
    let retained = money
        .in_flight()
        .expect("the timed-out attempt is retained");
    *faults.attempt_timeout.lock().unwrap() = None;
    faults.pause(false);
    let settled = money.tick(Vec::new()).await;
    assert_eq!(settled.end, TickEnd::Applied, "{settled:?}");
    assert_eq!(settled.committed.len(), 2);
    let sent = faults.sent_since(from);
    assert_eq!(sent.len(), 2, "the parked send, then the re-send");
    assert_eq!(
        sent[0].candidate().id,
        sent[1].candidate().id,
        "the same attempt"
    );
    assert_eq!(
        sent[0].fingerprint(),
        sent[1].fingerprint(),
        "the same bytes"
    );
    assert_eq!(puts(&sent[0]), puts(&sent[1]));
    assert_eq!(money.stats().watermark_reads, 0, "never rebuilt");
    let _ = retained;
    assert_eq!(
        stored(&store).await,
        expected(held.iter()),
        "applied exactly once"
    );
    assert_eq!(watermark_of(&store, 201).await.map(|w| w.seq), Some(1));
}

/// Everything a test's log capture saw (designer 1A MW CHANGE 5: the refused tail's line).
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
    fn lines_with(&self, needle: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    }
}

/// Capture this thread's log lines until the guard drops (a current-thread tokio test).
fn capture() -> (Logs, tracing::subscriber::DefaultGuard) {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    (logs, guard)
}

/// Designer 1A MW CHANGE 1 (rider poison): two receipts with ONE operation id ridden before the
/// first commits. The second's address is already carried by the open candidate, so it is deferred
/// to the next chunk, where it meets the first's receipt and leaves for its owner's judgement (same
/// digest = done). The money applies once and the writer LIVES (never terminal).
#[tokio::test]
async fn two_riders_with_one_operation_id_apply_once_and_the_writer_lives() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 211).await;
    let receipt = Address {
        namespace: RECEIPT,
        key: b"operation-1".to_vec(),
    };
    let rider = |id: u64| Rider {
        id: RiderId(RUN_RIDER_IDS | id),
        kind: RiderKind::Receipt,
        predicates: vec![(receipt.clone(), Expect::Absent)],
        puts: vec![(receipt.clone(), Secret::new(b"receipt of op 1".to_vec()))],
        money: Some(only("run-widgets", 40)),
    };
    money.ride(rider(1));
    money.ride(rider(2));
    let first = vec![unit(1)];
    let tagged = ids(&first);
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(!outcome.terminal());
    assert_eq!(
        outcome.riders,
        vec![
            RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 1)),
            RiderEnd::Conflicted {
                id: RiderId(RUN_RIDER_IDS | 2),
                seen: vec![Some(b"receipt of op 1".to_vec())],
            },
        ],
        "the second meets the first's receipt"
    );
    assert_eq!(outcome.committed, vec![tagged[0].0]);
    assert_eq!(outcome.chunks, 1, "the deferred rider applied nothing");
    let run_money = vec![only("run-widgets", 40)];
    assert_eq!(
        stored(&store).await,
        expected(first.iter().chain(&run_money)),
        "the operation's money applies once"
    );
    let later = vec![unit(2)];
    let lives = money.tick(ids(&later)).await;
    assert_eq!(lives.end, TickEnd::Applied, "the writer lives: {lives:?}");
    assert_eq!(lives.chunks, 1);
    assert_eq!(
        stored(&store).await,
        expected(first.iter().chain(&later).chain(&run_money))
    );
}

/// Designer 1A MW CHANGE 1: a rider whose rows are not a valid commit (Prepare::Invalid: here a
/// repeated predicate of its own) is ejected ALONE, refused and reported; never the node. The
/// tail beside it commits and the writer lives.
#[tokio::test]
async fn a_rider_that_is_not_a_valid_commit_is_refused_alone_and_the_writer_lives() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 231).await;
    let receipt = Address {
        namespace: RECEIPT,
        key: b"twice".to_vec(),
    };
    money.ride(Rider {
        id: RiderId(RUN_RIDER_IDS | 1),
        kind: RiderKind::Receipt,
        predicates: vec![
            (receipt.clone(), Expect::Absent),
            (receipt.clone(), Expect::Absent),
        ],
        puts: vec![(receipt, Secret::new(b"never".to_vec()))],
        money: Some(only("run-widgets", 40)),
    });
    let held = vec![unit(5)];
    let tagged = ids(&held);
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(!outcome.terminal());
    assert_eq!(outcome.riders.len(), 1, "{outcome:?}");
    assert!(
        matches!(&outcome.riders[0], RiderEnd::Refused { id, .. } if *id == RiderId(RUN_RIDER_IDS | 1)),
        "{outcome:?}"
    );
    assert_eq!(outcome.committed, vec![tagged[0].0]);
    assert_eq!(money.stats().refused_riders, 1);
    assert_eq!(
        stored(&store).await,
        expected(held.iter()),
        "the refused rider's money is not written"
    );
    assert_eq!(money.tick(ids(&[unit(6)])).await.end, TickEnd::Applied);
}

/// FREEZE BLOCKER 6 (designer 1A-switch, ruling on SW-MW a9d6b91b55; replaces CHANGE 2's store
/// proof): only a SIZE answer proves one item too large. With NO declared bound a store that
/// accepts less than one tail needs answers a plain refusal, which is not a size answer: the tail
/// is never refused alone (it is a served unit's bill). It is re-sent as it is, the writer is
/// never terminal (the money latch is what protects the node), and once the store accepts it,
/// everything commits exactly once.
#[tokio::test]
async fn a_single_tail_the_store_refuses_without_a_size_answer_is_never_refused_alone() {
    let faults = Faults::new(None);
    faults.accept.store(16 * 1024, Ordering::SeqCst);
    let store = writer(&faults).await;
    let mut money = open(&store, 241).await;
    let huge = spread_with(1, 100, 1_000);
    let small = [unit(3), unit(4)];
    let all_tails = vec![huge, small[0].clone(), small[1].clone()];
    let tagged = ids(&all_tails);
    let mut outcomes = vec![money.tick(tagged.clone()).await];
    for _ in 0..12 {
        outcomes.push(money.tick(Vec::new()).await);
    }
    assert!(
        outcomes
            .iter()
            .all(|o| o.refused.is_empty() && !o.terminal()),
        "{outcomes:?}"
    );
    assert_eq!(money.stats().refused_tails, 0);
    assert_eq!(money.pending(), 3, "every tail is still held");
    faults.accept.store(0, Ordering::SeqCst);
    outcomes.extend(settle(&mut money, Vec::new()).await);
    assert!(
        outcomes.iter().all(|o| o.refused.is_empty()),
        "{outcomes:?}"
    );
    let mut all = committed(&outcomes);
    all.sort();
    let mut want: Vec<TailId> = tagged.iter().map(|(id, _)| *id).collect();
    want.sort();
    assert_eq!(all, want);
    assert_eq!(
        stored(&store).await,
        expected(all_tails.iter()),
        "billed once"
    );
}

/// FREEZE BLOCKER 6: `Overloaded` is the host being busy, not a size answer. A store answering
/// Overloaded between accepted commits never makes a served unit's small tail refused alone: the
/// same tail is re-sent until it commits, exactly once. Then a run of Overloaded answers: the same.
#[tokio::test]
async fn an_overloaded_store_never_proves_a_tail_too_large() {
    let faults = Faults::new(Some(256 * 1024));
    let store = writer(&faults).await;
    let mut money = open(&store, 271).await;
    // Busy on every other commit: Overloaded, accepted, Overloaded, accepted, ...
    *faults.overload.lock().unwrap() = (0..16).map(|i| i % 2 == 0).collect();
    let first = vec![unit(7)];
    let tagged = ids(&first);
    let mut outcomes = settle(&mut money, tagged.clone()).await;
    assert!(
        outcomes.iter().all(|o| o.refused.is_empty()),
        "{outcomes:?}"
    );
    assert_eq!(committed(&outcomes), vec![tagged[0].0]);
    assert_eq!(stored(&store).await, expected(first.iter()), "billed once");
    // Busy for six commits in a row.
    *faults.overload.lock().unwrap() = vec![true; 6];
    let second = vec![unit(8)];
    let later = ids(&second);
    let more = settle(&mut money, later.clone()).await;
    assert!(more.iter().all(|o| o.refused.is_empty()), "{more:?}");
    assert_eq!(committed(&more), vec![later[0].0]);
    outcomes.extend(more);
    assert_eq!(money.stats().refused_tails, 0);
    assert_eq!(
        stored(&store).await,
        expected(first.iter().chain(&second)),
        "billed once each"
    );
}

/// FREEZE BLOCKER 6: a tail that alone encodes over the store's DECLARED bound (the bound
/// `RuntimeJournal::commit_limits` is decided from) is positively too large: refused alone before
/// any send and CODED BUSBAR-8036 exactly once, even while the store is busy for the tail behind
/// it, which commits once.
#[tokio::test]
async fn a_tail_over_the_declared_bound_is_refused_alone_and_coded_8036_once() {
    let (logs, _guard) = capture();
    let faults = Faults::new(Some(80 * 1024));
    let store = writer(&faults).await;
    let mut money = open(&store, 281).await;
    *faults.overload.lock().unwrap() = vec![true; 2];
    let huge = spread_with(1, 100, 1_000);
    let small = [unit(3)];
    let tagged = ids(&[huge, small[0].clone()]);
    let outcomes = settle(&mut money, tagged.clone()).await;
    let refused: Vec<(TailId, Refusal)> = outcomes
        .iter()
        .flat_map(|outcome| outcome.refused.iter().cloned())
        .collect();
    assert_eq!(refused, vec![(tagged[0].0, Refusal::TooLarge)]);
    assert_eq!(committed(&outcomes), vec![tagged[1].0]);
    assert_eq!(money.stats().refused_tails, 1);
    let lines = logs.lines_with("BUSBAR-8036");
    assert_eq!(lines.len(), 1, "one refusal, one code: {lines:?}");
    assert!(
        lines[0].contains(&format!("unit={}", tagged[0].0 .0)),
        "{}",
        lines[0]
    );
    assert_eq!(stored(&store).await, expected(small.iter()));
}

/// FREEZE BLOCKER 6 (one refusal, one code): a RUN rider over the declared bound is refused alone
/// and handed to its owner ([`RiderEnd::Refused`], `TooLarge`) exactly once; the writer codes TAILS
/// only (8036), so it never codes the rider as a tail: its owner codes it once (IX-D
/// `RunBook::rode`: BUSBAR-8035). The tail beside it commits.
#[tokio::test]
async fn a_run_rider_over_the_declared_bound_is_handed_to_its_owner_and_never_coded_as_a_tail() {
    let (logs, _guard) = capture();
    let faults = Faults::new(Some(80 * 1024));
    let store = writer(&faults).await;
    let mut money = open(&store, 291).await;
    let receipt = Address {
        namespace: RECEIPT,
        key: b"run-over-the-bound".to_vec(),
    };
    money.ride(Rider {
        id: RiderId(RUN_RIDER_IDS | 7),
        kind: RiderKind::Receipt,
        predicates: vec![(receipt.clone(), Expect::Absent)],
        puts: vec![(receipt, Secret::new(vec![0x5a; 100 * 1024]))],
        money: Some(only("run-widgets", 40)),
    });
    let held = vec![unit(9)];
    let tagged = ids(&held);
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert_eq!(
        outcome.riders,
        vec![RiderEnd::Refused {
            id: RiderId(RUN_RIDER_IDS | 7),
            refusal: Refusal::TooLarge,
        }]
    );
    assert!(outcome.refused.is_empty(), "a rider is not a tail");
    assert_eq!(outcome.committed, vec![tagged[0].0]);
    assert_eq!(money.stats().refused_riders, 1);
    assert_eq!(money.stats().refused_tails, 0);
    let lines = logs.lines_with("BUSBAR-8036");
    assert!(
        lines.is_empty(),
        "the rider's owner codes it (8035), never the writer as a tail: {lines:?}"
    );
    assert_eq!(
        stored(&store).await,
        expected(held.iter()),
        "nothing of the rider is written"
    );
}

/// Designer 1A MW CHANGE 5: a tail refused alone is a bill LOST for a request already served. Its
/// one line is CODED (BUSBAR-8036) and carries what an operator needs to correct it: the unit, every
/// cell with its delta, every metering row with its pricing version. Counted as before.
#[tokio::test]
async fn a_tail_refused_alone_is_coded_with_its_unit_cells_deltas_and_pricing_version() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 251).await;
    let near = only("widgets", i128::MAX - 10);
    let mut over = only("widgets", 100);
    over.add_meter(
        MeterIdentity {
            common: (
                "key-widget-1".into(),
                19_675,
                LANE.into(),
                "widget-provider".into(),
                0,
                "group:widgets".into(),
                "widget-card-v3".into(),
            ),
            role: None,
        },
        MeterDelta {
            pricing: None,
            requests: 1,
            usage_units: BTreeMap::new(),
        },
    )
    .unwrap();
    let tagged = ids(&[near.clone(), over]);
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert_eq!(outcome.refused.len(), 1);
    assert_eq!(money.stats().refused_tails, 1);
    let lines = logs.lines_with("BUSBAR-8036");
    assert_eq!(lines.len(), 1, "one coded line per refused tail: {lines:?}");
    let line = &lines[0];
    for needle in [
        format!("unit={}", tagged[1].0 .0),
        "widgets".to_owned(),
        "delta=100".to_owned(),
        "key-widget-1".to_owned(),
        "pricing_version=widget-card-v3".to_owned(),
        "requests=1".to_owned(),
    ] {
        assert!(line.contains(&needle), "{needle} in {line}");
    }
    assert_eq!(stored(&store).await, expected([near].iter()));
}

/// Designer 1A MW CHANGE 6 (put back from the deleted three-writers test): a decided refusal whose
/// watermark read shows THIS batch's own target counts as APPLIED (adopted once, reported
/// committed), never refused; the writer goes on. Green on arrival: a pin of commit.rs's decided
/// path.
#[tokio::test]
async fn a_conflict_where_the_watermark_reads_this_batchs_own_target_counts_as_applied() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 261).await;
    let held = vec![unit(17), unit(18)];
    let tagged = ids(&held);
    faults.conflict_after_apply.store(true, Ordering::SeqCst);
    let from = faults.commits();
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(!outcome.terminal());
    assert_eq!(outcome.chunks, 1);
    assert_eq!(
        outcome.committed,
        tagged.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert_eq!(money.stats().conflicts, 1);
    assert_eq!(money.stats().watermark_reads, 1);
    assert_eq!(faults.commits() - from, 1, "never re-sent");
    assert_eq!(watermark_of(&store, 261).await, Some(money.watermark()));
    assert_eq!(money.watermark().seq, 1);
    assert_eq!(stored(&store).await, expected(held.iter()), "applied once");
    let later = vec![unit(19)];
    assert_eq!(money.tick(ids(&later)).await.end, TickEnd::Applied);
    assert_eq!(stored(&store).await, expected(held.iter().chain(&later)));
}

/// A run receipt rider with `micros` of run money, written `Absent` at `key`.
fn run_rider(id: u64, key: &[u8], micros: i128) -> (Rider, Address) {
    let receipt = Address {
        namespace: RECEIPT,
        key: key.to_vec(),
    };
    let rider = Rider {
        id: RiderId(RUN_RIDER_IDS | id),
        kind: RiderKind::Receipt,
        predicates: vec![(receipt.clone(), Expect::Absent)],
        puts: vec![(receipt.clone(), Secret::new(b"run-done".to_vec()))],
        money: Some(only("run-widgets", micros)),
    };
    (rider, receipt)
}

/// Every rider end the outcomes report, in order.
fn rider_ends(outcomes: &[TickOutcome]) -> Vec<RiderEnd> {
    outcomes
        .iter()
        .flat_map(|outcome| outcome.riders.iter().cloned())
        .collect()
}

/// Designer 1A-switch REVIEW 15:41 CHANGE 3: a candidate the validator refuses for a cause that is
/// NO item's fault (its scratch allocation could not be reserved) never refuses a rider alone: the
/// batch is built and sent again on a later tick, and the run rider's money is billed once. Alone,
/// and again beside a tail.
#[tokio::test]
async fn a_rider_is_never_refused_alone_for_a_cause_that_is_not_its_own() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 301).await;
    let (rider, receipt) = run_rider(11, b"run-not-its-fault", 40);
    money.ride(rider);
    invalid_next(1);
    let outcomes = settle(&mut money, Vec::new()).await;
    assert_eq!(
        rider_ends(&outcomes),
        vec![RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 11))]
    );
    assert_eq!(money.stats().refused_riders, 0);
    assert_eq!(
        read_rows(&store, vec![receipt]).await.unwrap(),
        vec![Some(b"run-done".to_vec())]
    );
    // Beside a tail, failing twice.
    let (rider, _) = run_rider(12, b"run-not-its-fault-2", 50);
    money.ride(rider);
    invalid_next(2);
    let held = vec![unit(5)];
    let tagged = ids(&held);
    let more = settle(&mut money, tagged.clone()).await;
    assert_eq!(
        rider_ends(&more),
        vec![RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 12))]
    );
    assert_eq!(committed(&more), vec![tagged[0].0]);
    assert_eq!(money.stats().refused_riders, 0);
    assert_eq!(
        stored(&store).await,
        expected([only("run-widgets", 40), only("run-widgets", 50), unit(5)].iter()),
        "every bill once"
    );
}

/// CHANGE 3: the rider that is invalid ALONE (a repeated predicate of its own) is the one refused
/// alone; the innocent rider beside it and the tail commit. (Pin.)
#[tokio::test]
async fn the_rider_invalid_alone_is_the_one_refused_and_the_innocent_one_commits() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 311).await;
    let (innocent, receipt) = run_rider(21, b"run-innocent", 40);
    let (mut culprit, _) = run_rider(22, b"run-culprit", 60);
    let again = culprit.predicates[0].clone();
    culprit.predicates.push(again);
    money.ride(innocent);
    money.ride(culprit);
    let held = vec![unit(6)];
    let tagged = ids(&held);
    let outcomes = settle(&mut money, tagged.clone()).await;
    let ends = rider_ends(&outcomes);
    assert!(
        ends.contains(&RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 21))),
        "{ends:?}"
    );
    assert_eq!(
        ends.iter()
            .filter(|end| matches!(end, RiderEnd::Refused { .. }))
            .collect::<Vec<_>>(),
        vec![&RiderEnd::Refused {
            id: RiderId(RUN_RIDER_IDS | 22),
            refusal: Refusal::Invalid(format!(
                "{:?}",
                busbar_contract::persistence::InvalidCandidate::DuplicatePredicate
            )),
        }],
        "{ends:?}"
    );
    assert_eq!(committed(&outcomes), vec![tagged[0].0]);
    assert_eq!(money.stats().refused_riders, 1);
    assert_eq!(
        read_rows(&store, vec![receipt]).await.unwrap(),
        vec![Some(b"run-done".to_vec())]
    );
    assert_eq!(
        stored(&store).await,
        expected([only("run-widgets", 40), unit(6)].iter())
    );
}

/// Designer 1A-switch NOTE (terminal decided conflict): a condition conflict with `W` reading
/// unchanged and nothing else to explain it (no rider) is not proof the store will never take the
/// batch. Nothing applied (W reads previous), so the batch is built again and sent ONCE more on the
/// next tick: it applies exactly once and the writer lives.
#[tokio::test]
async fn a_decided_conflict_nothing_explains_is_sent_once_more_and_applies_once() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 321).await;
    faults.conflict_without_apply.store(1, Ordering::SeqCst);
    let held = vec![unit(21)];
    let tagged = ids(&held);
    let outcomes = settle(&mut money, tagged.clone()).await;
    assert_eq!(committed(&outcomes), vec![tagged[0].0]);
    assert_eq!(money.watermark().seq, 1);
    assert_eq!(watermark_of(&store, 321).await, Some(money.watermark()));
    assert_eq!(stored(&store).await, expected(held.iter()), "applied once");
}

/// The same conflict TWICE for one batch, W unchanged and nothing to explain it: the store's reads
/// do not see what its commit evaluated (a store consistency fault). Terminal and paged, naming that
/// fault; nothing was applied.
#[tokio::test]
async fn a_decided_conflict_nothing_explains_twice_is_terminal_and_names_the_store_fault() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 331).await;
    faults.conflict_without_apply.store(2, Ordering::SeqCst);
    let held = vec![unit(22)];
    let first = money.tick(ids(&held)).await;
    assert!(!first.terminal(), "{first:?}");
    let second = money.tick(Vec::new()).await;
    match &second.end {
        TickEnd::Refused(reason) => assert!(reason.contains("consistency"), "{reason}"),
        other => panic!("terminal after the second unexplained conflict: {other:?}"),
    }
    assert_eq!(watermark_of(&store, 331).await.map(|w| w.seq), Some(0));
    assert!(stored(&store).await.is_empty(), "nothing applied");
}

/// The node rows `node`'s own money rows write for `tail` alone (over no committed total).
fn node_rows_of(node: u64, tail: &MoneyTail) -> BTreeSet<Address> {
    let mut batch = MoneyBatch::default();
    batch.add_tail(tail).expect("the tail folds");
    own_rows(node, &batch, &OwnTotals::default())
        .expect("the rows build")
        .0
        .into_iter()
        .map(|(address, _)| address)
        .collect()
}

/// Every line of `lines` naming `id` as its unit.
fn naming(lines: &[String], id: TailId) -> usize {
    let unit = format!("unit={} ", id.0);
    lines.iter().filter(|line| line.contains(&unit)).count()
}

/// Designer 1A-switch RULING 16:33 and REVIEW 17:15 / 17:17 MUST 1: a rider whose Put names a node
/// row its OWN money folds into is valid by its own rows beside `W`, and invalid in every candidate
/// it rides (its own money writes that row too). Its check alone folds its own money exactly as
/// the batch does, so it is POSITIVELY the culprit: refused alone and handed to its owner, the
/// tails beside it commit in the same tick, and the writer never stalls on it (red: it was sent
/// alone, invalid again, every tick, and no tail committed again).
#[tokio::test]
async fn the_rider_naming_its_own_money_row_is_refused_alone_and_the_tails_commit() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let node = 341;
    let mut money = open(&store, node).await;
    let held = vec![unit(7), unit(8)];
    let tails_rows: BTreeSet<Address> = held
        .iter()
        .flat_map(|tail| node_rows_of(node, tail))
        .collect();
    let (mut rider, receipt) = run_rider(41, b"run-names-its-own-row", 40);
    let own_row = node_rows_of(node, rider.money.as_ref().expect("run money"))
        .into_iter()
        .find(|address| !tails_rows.contains(address))
        .expect("the run money writes a node row no tail writes");
    rider
        .puts
        .push((own_row, Secret::new(b"not a total".to_vec())));
    money.ride(rider);
    let tagged = ids(&held);
    let outcomes = settle(&mut money, tagged.clone()).await;
    assert!(outcomes.iter().all(|o| !o.terminal()), "{outcomes:?}");
    assert_eq!(
        rider_ends(&outcomes),
        vec![RiderEnd::Refused {
            id: RiderId(RUN_RIDER_IDS | 41),
            refusal: Refusal::Invalid(format!("{:?}", InvalidCandidate::Overlap)),
        }]
    );
    assert_eq!(
        committed(&outcomes),
        tagged.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert_eq!(money.stats().refused_riders, 1);
    assert_eq!(money.tail_cap, None);
    assert_eq!(
        read_rows(&store, vec![receipt]).await.unwrap(),
        vec![None],
        "nothing of the refused rider is written"
    );
    assert_eq!(stored(&store).await, expected(held.iter()), "billed once");
    let later = vec![unit(9)];
    assert_eq!(money.tick(ids(&later)).await.end, TickEnd::Applied);
    assert_eq!(stored(&store).await, expected(held.iter().chain(&later)));
}

/// REVIEW 17:15 / 17:17 CHANGE 2 and CHANGE 3: a candidate invalid for a cause that never clears
/// (here `Version`: a writer fault, deterministic) is TERMINAL and paged, never a silent retry each
/// tick, and no rider is refused for it. A terminal writer never writes its held tails and a
/// restart takes a new node id, so each tail it holds (also one handed after the end) is logged
/// ONCE, coded BUSBAR-8036 with its unit, cells and deltas; the run rider it holds (its owner is
/// never told) is coded once too, naming the rider (FREEZE ITEM M1).
#[tokio::test]
async fn a_writer_fault_cause_is_terminal_and_codes_every_held_tail_once() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 351).await;
    let (rider, receipt) = run_rider(51, b"run-beside-a-writer-fault", 40);
    money.ride(rider);
    invalid_next_as(1, InvalidCandidate::Version);
    let held = vec![unit(10), unit(11)];
    let tagged = ids(&held);
    let from = faults.attempts();
    let first = money.tick(tagged.clone()).await;
    match &first.end {
        TickEnd::Refused(reason) => assert!(reason.contains("Version"), "{reason}"),
        other => panic!("a writer fault is terminal at once: {other:?}"),
    }
    assert!(first.riders.is_empty(), "no rider is refused: {first:?}");
    assert_eq!(money.stats().refused_riders, 0);
    let later = vec![unit(12)];
    let tagged_later = ids(&later);
    let again = money.tick(tagged_later.clone()).await;
    assert!(again.terminal(), "sticky: {again:?}");
    assert!(money.tick(Vec::new()).await.terminal());
    assert_eq!(faults.attempts(), from, "nothing is ever sent");
    let lines = logs.lines_with("BUSBAR-8036");
    assert_eq!(
        lines.len(),
        4,
        "each held tail and the held rider once: {lines:?}"
    );
    assert_eq!(
        naming_rider(&lines, RUN_RIDER_IDS | 51).len(),
        1,
        "{lines:?}"
    );
    assert_eq!(money.stats().unbilled, 4);
    for (id, _) in tagged.iter().chain(&tagged_later) {
        assert_eq!(naming(&lines, *id), 1, "{id:?} in {lines:?}");
    }
    assert!(
        lines.iter().all(|line| line.contains("delta=")),
        "{lines:?}"
    );
    assert_eq!(read_rows(&store, vec![receipt]).await.unwrap(), vec![None]);
    assert!(stored(&store).await.is_empty(), "nothing applied");
}

/// REVIEW 17:15 HOLDS / TESTS owed (fenced is not unexplained): after one unexplained conflict the
/// writer is taken over; the next send's answer is a FENCE, reported Fenced (sticky), never counted
/// as the second unexplained conflict (the store-consistency refusal). Its held tail is logged
/// once, coded BUSBAR-8036 (CHANGE 3).
#[tokio::test]
async fn a_fence_after_an_unexplained_conflict_is_fenced_and_not_a_store_fault() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let first = writer(&faults).await;
    let mut zombie = open(&first, 361).await;
    faults.conflict_without_apply.store(1, Ordering::SeqCst);
    let held = vec![unit(23)];
    let tagged = ids(&held);
    let once = zombie.tick(tagged.clone()).await;
    assert!(matches!(once.end, TickEnd::Uncertain(_)), "{once:?}");
    let successor = writer(&faults).await;
    take_over(&successor, first.authority().expect("the first writer"))
        .await
        .expect("the successor takes the first writer over");
    let fenced = zombie.tick(Vec::new()).await;
    assert!(
        matches!(fenced.end, TickEnd::Fenced(_)),
        "a fence, not an unexplained conflict: {fenced:?}"
    );
    let again = zombie.tick(Vec::new()).await;
    assert!(matches!(again.end, TickEnd::Fenced(_)), "sticky: {again:?}");
    assert_eq!(watermark_of(&successor, 361).await.map(|w| w.seq), Some(0));
    assert!(stored(&successor).await.is_empty(), "nothing applied");
    let lines = logs.lines_with("BUSBAR-8036");
    assert_eq!(lines.len(), 1, "the held tail once: {lines:?}");
    assert_eq!(naming(&lines, tagged[0].0), 1, "{lines:?}");
}

/// TESTS owed (REVIEW 17:17): a riders-alone halving (one rider valid alone, tails beside it, the
/// candidate invalid for an address cause) is undone by the riders-alone apply: `tail_cap` is
/// `None` again, the tails commit in the same tick, and the next tick takes every tail in one
/// batch.
#[tokio::test]
async fn after_a_riders_alone_apply_the_tail_cap_is_none_again() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 371).await;
    let (rider, receipt) = run_rider(71, b"run-alone-first", 40);
    money.ride(rider);
    invalid_next_as(1, InvalidCandidate::Overlap);
    let held = vec![unit(13), unit(14)];
    let tagged = ids(&held);
    let outcome = money.tick(tagged.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert_eq!(
        outcome.riders,
        vec![RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 71))]
    );
    assert_eq!(
        outcome.committed,
        tagged.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert_eq!(outcome.chunks, 2, "the rider alone, then the tails");
    assert_eq!(money.tail_cap, None, "the halving is undone");
    assert_eq!(money.rider_cap, None);
    let later: Vec<MoneyTail> = (0..4).map(|i| unit(30 + i)).collect();
    let next = money.tick(ids(&later)).await;
    assert_eq!(next.end, TickEnd::Applied, "{next:?}");
    assert_eq!(next.chunks, 1, "every tail in one batch");
    assert_eq!(
        read_rows(&store, vec![receipt]).await.unwrap(),
        vec![Some(b"run-done".to_vec())]
    );
    let run_money = vec![only("run-widgets", 40)];
    assert_eq!(
        stored(&store).await,
        expected(held.iter().chain(&later).chain(&run_money))
    );
}

/// REVIEW 17:15 CHANGE 4 / TESTS owed (the check alone's error path): a rider's check alone that
/// cannot be stamped for a transient cause refuses nobody (the batch is built and sent again,
/// everything commits once); one the store's authority denies is a FENCE, as a prepare denied it
/// is: terminal, sticky, no rider refused, nothing more sent, the held tail coded once and the
/// held rider's money coded once (FREEZE ITEM M1: its owner is never told).
#[tokio::test]
async fn a_rider_check_alone_not_stamped_is_retried_and_one_denied_authority_is_fenced() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 381).await;
    let (rider, receipt) = run_rider(81, b"run-check-unstamped", 40);
    money.ride(rider);
    invalid_next_as(1, InvalidCandidate::Overlap);
    alone_denied(AccessError::Entropy);
    let held = vec![unit(15)];
    let tagged = ids(&held);
    let outcomes = settle(&mut money, tagged.clone()).await;
    assert!(
        matches!(outcomes[0].end, TickEnd::Uncertain(_)),
        "{outcomes:?}"
    );
    assert_eq!(
        rider_ends(&outcomes),
        vec![RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 81))]
    );
    assert_eq!(committed(&outcomes), vec![tagged[0].0]);
    assert_eq!(money.stats().refused_riders, 0);
    assert_eq!(
        read_rows(&store, vec![receipt]).await.unwrap(),
        vec![Some(b"run-done".to_vec())]
    );
    let mut fenced = open(&store, 391).await;
    let (rider, denied) = run_rider(91, b"run-check-denied", 50);
    fenced.ride(rider);
    invalid_next_as(1, InvalidCandidate::Overlap);
    alone_denied(AccessError::Authority);
    let later = vec![unit(16)];
    let tagged_later = ids(&later);
    let from = faults.attempts();
    let outcome = fenced.tick(tagged_later.clone()).await;
    assert!(matches!(outcome.end, TickEnd::Fenced(_)), "{outcome:?}");
    assert!(
        outcome.riders.is_empty(),
        "no rider is refused: {outcome:?}"
    );
    let again = fenced.tick(Vec::new()).await;
    assert!(matches!(again.end, TickEnd::Fenced(_)), "sticky: {again:?}");
    assert_eq!(faults.attempts(), from, "a fenced writer sends nothing");
    assert_eq!(read_rows(&store, vec![denied]).await.unwrap(), vec![None]);
    let run_money = vec![only("run-widgets", 40)];
    assert_eq!(
        stored(&store).await,
        expected(held.iter().chain(&run_money)),
        "only the first writer's money"
    );
    let lines = logs.lines_with("BUSBAR-8036");
    assert_eq!(
        lines.len(),
        2,
        "the fenced writer's held tail and held rider once: {lines:?}"
    );
    assert_eq!(naming(&lines, tagged_later[0].0), 1, "{lines:?}");
    assert_eq!(
        naming_rider(&lines, RUN_RIDER_IDS | 91).len(),
        1,
        "{lines:?}"
    );
    assert_eq!(fenced.stats().unbilled, 2);
}

/// IX-D CHANGE 5b: a rider whose id and kind disagree (a Receipt below `RUN_RIDER_IDS`; designer
/// ruling 16:09 deleted the only other kind, `Correction`) is refused ALONE as `Invalid` and
/// counted; the honest rider and the tail beside it commit. Driven through `ride_release_path`, the
/// release behaviour of `ride` (the `debug_assert` is skipped), because a debug test build would
/// panic at the assert.
#[tokio::test]
async fn a_rider_whose_id_and_kind_disagree_is_refused_alone_and_the_others_commit() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 341).await;
    let (honest, honest_receipt) = run_rider(RUN_RIDER_IDS | 1, b"run-honest", 40);
    let (mut low_receipt, low_address) = run_rider(5, b"run-low-id", 60);
    low_receipt.id = RiderId(5);
    money.ride(honest);
    money.ride_release_path(low_receipt);
    let held = vec![unit(7)];
    let tagged = ids(&held);
    let outcomes = settle(&mut money, tagged.clone()).await;
    let ends = rider_ends(&outcomes);
    let why = Refusal::Invalid("rider id outside its owner's range".into());
    assert!(
        ends.contains(&RiderEnd::Committed(RiderId(RUN_RIDER_IDS | 1))),
        "{ends:?}"
    );
    assert!(
        ends.contains(&RiderEnd::Refused {
            id: RiderId(5),
            refusal: why
        }),
        "{ends:?}"
    );
    assert_eq!(ends.len(), 2, "{ends:?}");
    assert_eq!(committed(&outcomes), vec![tagged[0].0]);
    assert_eq!(money.stats().refused_riders, 1);
    assert_eq!(
        read_rows(&store, vec![honest_receipt, low_address])
            .await
            .unwrap(),
        vec![Some(b"run-done".to_vec()), None],
        "only the honest rider's rows are written"
    );
    assert_eq!(
        stored(&store).await,
        expected([unit(7), only("run-widgets", 40)].iter()),
        "a refused rider's money is not written"
    );
}

/// Every line of `lines` naming rider `id` (its `rider` field).
fn naming_rider(lines: &[String], id: u64) -> Vec<String> {
    let rider = format!("rider={id} ");
    lines
        .iter()
        .filter(|line| line.contains(&rider))
        .cloned()
        .collect()
}

/// Designer 1 review burst 19:40, FREEZE ITEM M1: a TERMINAL writer never writes what it holds and
/// a restart takes a new node id, so a run rider's money it holds is a bill no process writes, and
/// its owner is never told (no rider end leaves a terminal writer). Its money is coded ONCE
/// (BUSBAR-8036, naming the rider), as a held tail's is; a rider handed after the end too. Each
/// line says whether its batch was handed to the store (`in_doubt`: the batch may have applied, so
/// the node's rows are compared before any correction, never a second bill): here a send answered
/// a conflict that applied nothing, then the watermark was overwritten behind the writer's back, so
/// the batch in flight is in doubt and what was handed after it is not.
#[tokio::test]
async fn a_terminal_writer_codes_its_held_riders_money_once_and_marks_what_may_have_applied() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let node = 401;
    let mut money = open(&store, node).await;
    let (sent_rider, sent_receipt) = run_rider(61, b"run-in-the-batch-in-flight", 40);
    money.ride(sent_rider);
    faults.conflict_without_apply.store(1, Ordering::SeqCst);
    let sent = ids(&[unit(31)]);
    let first = money.tick(sent.clone()).await;
    assert!(matches!(first.end, TickEnd::Uncertain(_)), "{first:?}");
    let foreign = Watermark {
        seq: 9,
        digest: [3; 32],
    };
    let overwrite = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: vec![Mutation::Put {
            address: watermark_address(node).unwrap(),
            value: Secret::new(foreign.encode(node)),
        }],
        time: None,
        result: Secret::new(Vec::new()),
    })
    .unwrap();
    store.submit(overwrite).await.unwrap();
    let later = ids(&[unit(32)]);
    let refused = money.tick(later.clone()).await;
    assert!(matches!(refused.end, TickEnd::Refused(_)), "{refused:?}");
    assert!(refused.riders.is_empty(), "no rider end: {refused:?}");
    let (late_rider, late_receipt) = run_rider(62, b"run-handed-after-the-end", 50);
    money.ride(late_rider);
    assert!(money.tick(Vec::new()).await.terminal());
    assert!(money.tick(Vec::new()).await.terminal());
    let lines = logs.lines_with("BUSBAR-8036");
    assert_eq!(naming(&lines, sent[0].0), 1, "{lines:?}");
    assert_eq!(naming(&lines, later[0].0), 1, "{lines:?}");
    let in_flight = naming_rider(&lines, RUN_RIDER_IDS | 61);
    let handed_late = naming_rider(&lines, RUN_RIDER_IDS | 62);
    assert_eq!(in_flight.len(), 1, "the rider in flight once: {lines:?}");
    assert_eq!(
        handed_late.len(),
        1,
        "the rider handed late once: {lines:?}"
    );
    assert!(
        in_flight[0].contains("in_doubt=true") && in_flight[0].contains("delta=40"),
        "{in_flight:?}"
    );
    assert!(
        handed_late[0].contains("in_doubt=false") && handed_late[0].contains("delta=50"),
        "{handed_late:?}"
    );
    let tail_line = |id: TailId| {
        let unit = format!("unit={} ", id.0);
        lines
            .iter()
            .find(|line| line.contains(&unit))
            .cloned()
            .unwrap_or_default()
    };
    assert!(tail_line(sent[0].0).contains("in_doubt=true"), "{lines:?}");
    assert!(
        tail_line(later[0].0).contains("in_doubt=false"),
        "{lines:?}"
    );
    assert_eq!(
        lines.len(),
        4,
        "two tails and two riders, each once: {lines:?}"
    );
    assert_eq!(money.stats().unbilled, 4, "each counted once");
    assert_eq!(
        read_rows(&store, vec![sent_receipt, late_receipt])
            .await
            .unwrap(),
        vec![None, None]
    );
    assert!(stored(&store).await.is_empty(), "nothing applied");
}

/// FREEZE ITEM M1 (the statement, pinned): a terminal writer KEEPS every tail it holds until the
/// process ends. None is reported refused or committed (no unit retires on it: the node's money
/// commit watermark only moves on an applied tick), no outbox place is returned (the flusher's
/// count stands), and the money latch, no batch ever committing again, stalls and stays stalled:
/// every request that would create a money tail is refused until a restart.
#[tokio::test]
async fn a_terminal_writer_keeps_its_held_tails_their_places_and_the_stall_until_restart() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 411).await;
    let latch = Arc::clone(&money.latch);
    latch.publish_outbox(2);
    invalid_next_as(1, InvalidCandidate::Version);
    let held = ids(&[unit(41), unit(42)]);
    let first = money.tick(held.clone()).await;
    assert!(matches!(first.end, TickEnd::Refused(_)), "{first:?}");
    let again = money.tick(Vec::new()).await;
    assert!(again.terminal(), "{again:?}");
    for outcome in [&first, &again] {
        assert!(
            outcome.refused.is_empty(),
            "none reported refused: {outcome:?}"
        );
        assert!(outcome.committed.is_empty(), "none committed: {outcome:?}");
        assert!(
            matches!(outcome.pass(), FlushPass::Fenced(_)),
            "{outcome:?}"
        );
    }
    assert_eq!(money.pending(), 2, "every held tail is kept");
    assert_eq!(money.stats().refused_tails, 0);
    assert_eq!(money.stats().unbilled, 2, "coded and counted once each");
    assert_eq!(latch.held(), 2, "no outbox place is returned");
    let past = Instant::now() + latch.limit() + Duration::from_secs(1);
    assert!(latch.observe(past), "no batch commits: the latch stalls");
    assert!(!latch.admit(), "money-creating requests are refused");
    assert!(money.tick(Vec::new()).await.terminal());
    assert!(latch.stalled(), "nothing clears it before a restart");
    assert_eq!(money.pending(), 2);
    assert!(stored(&store).await.is_empty(), "nothing applied");
}

/// Overwrite `node`'s money watermark behind its writer's back (a foreign watermark): the
/// writer's next `W` read refuses it terminally.
async fn overwrite_watermark(store: &Arc<CoreStore>, node: u64) {
    let foreign = Watermark {
        seq: 9,
        digest: [5; 32],
    };
    let overwrite = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: vec![Mutation::Put {
            address: watermark_address(node).unwrap(),
            value: Secret::new(foreign.encode(node)),
        }],
        time: None,
        result: Secret::new(Vec::new()),
    })
    .unwrap();
    store.submit(overwrite).await.unwrap();
}

/// Drive plain refusals of the HANDED batch until the writer shrinks it once (several items,
/// refused plainly `REFUSALS_BEFORE_HALVING` times, `W` read unchanged), then the rebuilt smaller
/// batch is handed too and refused.
async fn tick_until_one_shrink(money: &mut MoneyWriter, first: Vec<(TailId, MoneyTail)>) {
    let mut first = Some(first);
    for _ in 0..TICKS_TO_SETTLE {
        let outcome = money.tick(first.take().unwrap_or_default()).await;
        assert!(
            matches!(outcome.end, TickEnd::Uncertain(_)),
            "only plain refusals: {outcome:?}"
        );
        if money.stats().halvings == 1 {
            return;
        }
    }
    panic!("the batch never shrank: {:?}", money.stats());
}

/// Designer 1A-switch row c4 (pins efa42cfa71, "Shrink in_doubt"): a batch of four tails HANDED to
/// the store is shrunk (plain refusals, `W` read unchanged) and rebuilt as the front two; then the
/// writer ends for good (a foreign watermark). An attempt of the larger handed batch may still
/// apply, so EVERY tail it carried is coded `in_doubt=true`, not only the rebuilt front two.
/// Red before efa42cfa71: `name_held` marked only `chunk.tails.len()` front tails of the batch in
/// flight (`let sent_tails = sent.map_or(0, |chunk| chunk.tails.len());`), so tails 3 and 4 were
/// coded `in_doubt=false`.
#[tokio::test]
async fn a_terminal_end_after_a_shrink_codes_every_tail_the_handed_batch_carried_in_doubt() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let node = 421;
    let mut money = open(&store, node).await;
    faults.refuse.store(true, Ordering::SeqCst);
    let held = ids(&[unit(51), unit(52), unit(53), unit(54)]);
    tick_until_one_shrink(&mut money, held.clone()).await;
    let in_flight = money
        .chunk
        .as_ref()
        .expect("the rebuilt batch is in flight");
    assert_eq!(in_flight.tails.len(), 2, "rebuilt as the front two");
    faults.refuse.store(false, Ordering::SeqCst);
    overwrite_watermark(&store, node).await;
    let refused = money.tick(Vec::new()).await;
    assert!(matches!(refused.end, TickEnd::Refused(_)), "{refused:?}");
    assert!(money.tick(Vec::new()).await.terminal());
    let lines = logs.lines_with("BUSBAR-8036");
    for (id, _) in &held {
        assert_eq!(naming(&lines, *id), 1, "tail {} once: {lines:?}", id.0);
        let unit = format!("unit={} ", id.0);
        let line = lines.iter().find(|line| line.contains(&unit)).unwrap();
        assert!(
            line.contains("in_doubt=true"),
            "the shrunk handed batch carried tail {}: {line}",
            id.0
        );
    }
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(money.stats().unbilled, 4);
    assert!(stored(&store).await.is_empty(), "nothing applied");
}

/// Row c4, the riders half: a batch of two run riders (no tail) HANDED to the store is shrunk to
/// the front rider; the other is given back to the held riders. A terminal end codes BOTH
/// `in_doubt=true` (the larger handed batch may still apply). Red before efa42cfa71: a held
/// rider was always coded `in_doubt=false` (`unbilled_rider(self.node, rider, &reason, false)`).
#[tokio::test]
async fn a_terminal_end_after_a_shrink_codes_every_rider_the_handed_batch_carried_in_doubt() {
    let (logs, _guard) = capture();
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let node = 431;
    let mut money = open(&store, node).await;
    let (front, front_receipt) = run_rider(71, b"run-front-of-the-shrunk-batch", 60);
    let (back, back_receipt) = run_rider(72, b"run-back-of-the-shrunk-batch", 70);
    money.ride(front);
    money.ride(back);
    faults.refuse.store(true, Ordering::SeqCst);
    tick_until_one_shrink(&mut money, Vec::new()).await;
    let in_flight = money
        .chunk
        .as_ref()
        .expect("the rebuilt batch is in flight");
    assert_eq!(in_flight.riders.len(), 1, "rebuilt as the front rider");
    assert_eq!(money.riders.len(), 1, "the back rider is held again");
    faults.refuse.store(false, Ordering::SeqCst);
    overwrite_watermark(&store, node).await;
    let refused = money.tick(Vec::new()).await;
    assert!(matches!(refused.end, TickEnd::Refused(_)), "{refused:?}");
    assert!(refused.riders.is_empty(), "no rider end: {refused:?}");
    assert!(money.tick(Vec::new()).await.terminal());
    let lines = logs.lines_with("BUSBAR-8036");
    for (id, delta) in [(71, "delta=60"), (72, "delta=70")] {
        let named = naming_rider(&lines, RUN_RIDER_IDS | id);
        assert_eq!(named.len(), 1, "rider {id} once: {lines:?}");
        assert!(
            named[0].contains("in_doubt=true") && named[0].contains(delta),
            "the shrunk handed batch carried rider {id}: {named:?}"
        );
    }
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(money.stats().unbilled, 2);
    assert_eq!(
        read_rows(&store, vec![front_receipt, back_receipt])
            .await
            .unwrap(),
        vec![None, None]
    );
    assert!(stored(&store).await.is_empty(), "nothing applied");
}

/// A watermark row is exactly 49 bytes (version, node 8, sequence 8, digest 32): 49 decodes, 48 and 50 do not.
#[test]
fn watermark_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(WATERMARK_BYTES, 1 + 8 + 8 + 32);
    assert_eq!(WATERMARK_BYTES, 49);
    let mark = Watermark {
        seq: 9,
        digest: [5; 32],
    };
    let bytes = mark.encode(77);
    assert_eq!(bytes.len(), 49);
    assert_eq!(Watermark::decode(77, &bytes), Some(mark));
    assert_eq!(Watermark::decode(77, &bytes[..48]), None);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(longer.len(), 50);
    assert_eq!(Watermark::decode(77, &longer), None);
}

/// The fresh-node take is sent at most 8 times: a store that never decides sees exactly 8 sends, then `open`
/// gives up with its undecided error and sends no 9th.
#[tokio::test]
async fn take_attempts_admits_n_and_refuses_n_plus_one() {
    assert_eq!(TAKE_ATTEMPTS, 8);
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let from = faults.commits();
    // Every commit parks past the attempt timeout: nothing applies and the outcome is unknown.
    *faults.attempt_timeout.lock().unwrap() = Some(Duration::from_millis(20));
    faults.pause(true);
    let opened = open_again(&store, 301).await;
    assert!(
        matches!(&opened, Err(MoneyCommitError::Take(why)) if why == "undecided after every attempt"),
        "{:?}",
        opened.err()
    );
    assert_eq!(faults.commits() - from, 8, "eight sends, no ninth");
}
