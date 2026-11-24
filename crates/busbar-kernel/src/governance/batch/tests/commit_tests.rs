// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 MW: money's own per-node candidate per tick, through the REAL candidate path: a
//! [`MoneyWriter`] over the in-tree memory Store behind a fault wrapper that can declare a request
//! bound, refuse a commit before the Store sees it, apply one and lose its reply, or apply one and
//! never answer (the stalled audit destination). Every commit the wrapper forwards is one Store
//! commit. Every money assertion reads the Store (`read_bucket`, the watermark row), never the
//! writer's memory alone. Made-up units: widgets and gadgets.

use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Failure, Page, PersistenceBackend,
    Scan,
};
use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::batch::fold;
use crate::governance::persistence::node_cells::read_bucket;
use crate::governance::{cohort_tag, BudgetEra};
use crate::persistence::facade::Limits;
use crate::real_store::{memory_backend::MemoryBackend, take_over};

const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 86_400 * 19_675;
const BUCKET: &str = "group:widgets@day";
const LANE: &str = "widget-lane";
/// Bound on any wait, so a tick that never decides fails instead of hanging.
const PATIENCE: Duration = Duration::from_secs(60);
/// An audit line row of the stalled audit destination (not money's).
const AUDIT: [u8; 16] = *b"test.audit.line\0";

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
        })
    }
    fn commits(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    fn sent_since(&self, from: usize) -> Vec<PreparedCandidate> {
        self.sent.lock().unwrap()[from..].to_vec()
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
            if exhausted || self.refuse.load(Ordering::SeqCst) {
                self.refused.lock().unwrap().push(prepared);
                return Err(Failure::Refused);
            }
            self.sent.lock().unwrap().push(prepared.clone());
            let decision = self.inner.commit(prepared, key).await;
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

async fn open(store: &Arc<CoreStore>, node: u64) -> MoneyWriter {
    MoneyWriter::open(Arc::clone(store), node)
        .await
        .expect("a fresh node opens")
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

/// A unit whose three widget kinds no other unit counts: every such unit adds three rows.
fn spread(i: usize) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(key(Segment::Requests), 1).unwrap();
    for kind in ["a", "b", "c"] {
        tail.add_cell(
            key(Segment::Unit {
                lane: LANE.into(),
                unit: format!("widget-{i}-{kind}"),
                era: None,
            }),
            1_000_000,
        )
        .unwrap();
    }
    tail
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

/// A lost ack after the batch committed: the IDENTICAL retained candidate is re-driven (same
/// attempt id, same bytes), the Store answers its replay, and the money applies once. Tails that
/// arrive during the doubt never change the retained candidate: they ride the next batch.
#[tokio::test]
async fn a_lost_ack_applies_the_money_batch_once() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let mut money = open(&store, 11).await;
    let first: Vec<MoneyTail> = (0..3).map(|i| unit(1_500_000 + i)).collect();
    faults.lose_reply.store(true, Ordering::SeqCst);
    let from = faults.commits();
    let doubt = money.tick(first.clone()).await;
    assert!(
        matches!(doubt.end, TickEnd::Uncertain(_)),
        "a lost reply is not applied: {doubt:?}"
    );
    assert_eq!(doubt.chunks, 0);
    assert!(matches!(doubt.pass(), Pass::Unavailable(_)));
    assert_eq!(
        money.own(),
        &OwnTotals::default(),
        "nothing adopted in doubt"
    );
    assert_eq!(money.watermark(), None);
    assert_eq!(money.pending(), 3, "the tails stay held");
    let later = unit(2_000_000);
    let settled = money.tick([later.clone()]).await;
    assert_eq!(settled.end, TickEnd::Applied, "{settled:?}");
    assert_eq!(settled.pass(), Pass::Applied);
    assert_eq!(
        settled.chunks, 2,
        "the retained batch, then the new tail's batch"
    );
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
    assert_eq!(Some(watermark), money.watermark());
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
        let doubt = money.tick(held.clone()).await;
        assert!(matches!(doubt.end, TickEnd::Uncertain(_)), "{doubt:?}");
        // Killed here: the writer and its retained attempt die with the process.
    }
    let restarted = writer(&faults).await;
    let from = faults.commits();
    assert!(
        matches!(
            MoneyWriter::open(Arc::clone(&restarted), 21).await,
            Err(MoneyCommitError::NotFresh)
        ),
        "a restart never reuses a node that committed"
    );
    let mut fresh = open(&restarted, 22).await;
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
    assert_eq!(watermark_of(&restarted, 22).await, None);
}

/// A writer taken over by a successor is fenced by the store's writer fence: its batch applies
/// nothing, it reports Fenced (B6 `Pass::Fenced`) and never sends again.
#[tokio::test]
async fn a_zombie_writer_is_fenced() {
    let faults = Faults::new(None);
    let first = writer(&faults).await;
    let mut zombie = open(&first, 31).await;
    let before = unit(1_000_000);
    assert_eq!(zombie.tick([before.clone()]).await.end, TickEnd::Applied);
    let successor = writer(&faults).await;
    take_over(&successor, first.authority().expect("the first writer"))
        .await
        .expect("the successor takes the first writer over");
    let fenced = zombie.tick([unit(9_000_000)]).await;
    assert!(
        matches!(fenced.end, TickEnd::Fenced(_)),
        "the zombie is fenced: {fenced:?}"
    );
    assert!(matches!(fenced.pass(), Pass::Fenced(_)));
    assert_eq!(fenced.chunks, 0);
    let from = faults.commits() + faults.refused.lock().unwrap().len();
    let again = zombie.tick([unit(3)]).await;
    assert!(matches!(again.end, TickEnd::Fenced(_)), "sticky: {again:?}");
    assert_eq!(
        faults.commits() + faults.refused.lock().unwrap().len(),
        from,
        "a fenced writer never sends again"
    );
    assert_eq!(
        stored(&successor).await,
        expected([before].iter()),
        "nothing of the zombie's later batch applied"
    );
    assert_eq!(watermark_of(&successor, 31).await.map(|w| w.seq), Some(1));
}

/// Two nodes on one bucket, 1,000 ticks (half concurrent, half sequential in alternating order):
/// zero conflicts, one commit per node per tick, and the fleet sum is exact (fractions and a dated
/// era included). The candidates carry no predicate another node can make false.
#[tokio::test]
async fn two_nodes_on_one_bucket_for_1000_ticks_have_zero_conflicts_and_an_exact_sum() {
    const TICKS: u64 = 1_000;
    let faults = Faults::new(None);
    let left_store = writer(&faults).await;
    let right_store = writer(&faults).await;
    let mut left = open(&left_store, 41).await;
    let mut right = open(&right_store, 42).await;
    let from = faults.commits();
    for tick in 0..TICKS {
        let (a, b) = match tick % 3 {
            0 => tokio::join!(left.tick([unit(250_000)]), right.tick([unit(250_000)])),
            1 => {
                let a = left.tick([unit(250_000)]).await;
                (a, right.tick([unit(250_000)]).await)
            }
            _ => {
                let b = right.tick([unit(250_000)]).await;
                (left.tick([unit(250_000)]).await, b)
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
    let one = unit(250_000);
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
    let money_tick = tokio::time::timeout(PATIENCE, money.tick(held.clone()));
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
        vec![(watermark_address(51).unwrap(), None)],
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
    let held: Vec<MoneyTail> = (0..40).map(spread).collect();
    let from = faults.commits();
    let outcome = money.tick(held.clone()).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(outcome.chunks >= 3, "split into chunks: {outcome:?}");
    assert_eq!(outcome.tails, held.len());
    let sent = faults.sent_since(from);
    assert_eq!(
        sent.len(),
        outcome.chunks as usize,
        "one store commit per chunk"
    );
    let mut previous: Option<Watermark> = None;
    for (index, candidate) in sent.iter().enumerate() {
        let guards = predicates(candidate);
        assert_eq!(guards.len(), 1);
        assert_eq!(
            guards[0].1,
            previous.map(|watermark| watermark.encode(61)),
            "chunk {index} is guarded by the previous watermark"
        );
        let written = written_watermark(candidate, 61).expect("each chunk writes W");
        assert_eq!(
            written.seq,
            index as u64 + 1,
            "each chunk advances W by one"
        );
        assert!(puts(candidate).len() <= 32, "rows within the lowered bound");
        previous = Some(written);
    }
    assert_eq!(watermark_of(&store, 61).await, previous);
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
        let outcome = money.tick(held.clone()).await;
        assert!(matches!(outcome.end, TickEnd::Uncertain(_)), "{outcome:?}");
        assert_eq!(outcome.chunks, 2);
        assert!(outcome.tails > 0 && outcome.tails < held.len());
        assert_eq!(money.pending(), held.len() - outcome.tails);
        outcome.tails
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

/// After a restart the new process is a fresh node: its first batch is guarded by `Absent` on
/// its OWN watermark, it starts at sequence 1, and the old node's rows and watermark are untouched.
#[tokio::test]
async fn a_fresh_node_after_restart_starts_its_own_watermark() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    let old: Vec<MoneyTail> = (0..3).map(|i| unit(100 + i)).collect();
    let (old_watermark, old_rows) = {
        let mut money = open(&store, 81).await;
        for tail in &old {
            assert_eq!(money.tick([tail.clone()]).await.end, TickEnd::Applied);
        }
        (money.watermark(), money.own().usage.clone())
    };
    assert_eq!(old_watermark.map(|w| w.seq), Some(3));
    let restarted = writer(&faults).await;
    assert!(matches!(
        MoneyWriter::open(Arc::clone(&restarted), 81).await,
        Err(MoneyCommitError::NotFresh)
    ));
    let mut fresh = open(&restarted, 82).await;
    let from = faults.commits();
    let new = unit(5_000);
    assert_eq!(fresh.tick([new.clone()]).await.end, TickEnd::Applied);
    let sent = faults.sent_since(from);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        predicates(&sent[0]),
        vec![(watermark_address(82).unwrap(), None)],
        "a fresh node's first batch: Absent on its own watermark"
    );
    assert_eq!(fresh.watermark().map(|w| w.seq), Some(1));
    assert_eq!(
        watermark_of(&restarted, 81).await,
        old_watermark,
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
        for _ in 0..TICKS {
            let outcome = money.tick((0..rate).map(|_| unit(1_000))).await;
            assert_eq!(outcome.end, TickEnd::Applied);
            assert_eq!(outcome.tails, rate);
        }
        per_tick.push((faults.commits() - from) / TICKS);
        assert_eq!(money.watermark().map(|w| w.seq), Some(TICKS as u64));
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
    let refused = money.tick(held.clone()).await;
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

/// On a watermark conflict the writer reads W: equal to its own target means applied; anything
/// else is refused (sticky, paged) and never retried.
#[tokio::test]
async fn a_watermark_conflict_is_applied_only_when_the_watermark_is_this_batch() {
    let faults = Faults::new(None);
    let store = writer(&faults).await;
    // Three writers of one node id opened before any commit (a misconfigured double start).
    let mut first = open(&store, 111).await;
    let mut same = open(&store, 111).await;
    let mut other = open(&store, 111).await;
    let held = vec![unit(7)];
    assert_eq!(first.tick(held.clone()).await.end, TickEnd::Applied);
    let replayed = same.tick(held.clone()).await;
    assert_eq!(
        replayed.end,
        TickEnd::Applied,
        "W equals this batch's target"
    );
    assert_eq!(same.stats().conflicts, 1);
    assert_eq!(same.watermark(), first.watermark());
    let foreign = other.tick([unit(8)]).await;
    assert!(matches!(foreign.end, TickEnd::Refused(_)), "{foreign:?}");
    let sends = other.stats().sends;
    let again = other.tick([unit(9)]).await;
    assert!(matches!(again.end, TickEnd::Refused(_)));
    assert_eq!(
        other.stats().sends,
        sends,
        "a refused writer never sends again"
    );
    assert_eq!(stored(&store).await, expected(held.iter()));
}
