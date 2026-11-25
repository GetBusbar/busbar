// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RUN-ONCE JOIN (row IX-J) through MW's REAL money writer over the in-tree memory Store: the
//! run book's entries ride the node's one money candidate with `W` and the node's own tails.
//! Every money assertion reads the Store (the node rows, the watermark, the receipt row) or the
//! candidates the Store received, never a book's memory alone. Kind-neutral: a made-up plane
//! instance and made-up units (widgets).

use super::*;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use busbar_contract::persistence::{
    Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Mutation, Page,
    PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::batch::final_flush::commit::{
    read_rows, read_watermark, usage_cell, watermark_address, MoneyLatch, TailId, TickEnd,
};
use crate::governance::batch::fold;
use crate::governance::batch::run_tail::{
    receipt_address, RunBinding, RunReading, RunStats, RunUsage,
};
use crate::governance::batch::{CellKey, MoneyTail, Segment};
use crate::governance::persistence::node_cells::{read_bucket, UsageCell};
use crate::governance::{cohort_tag, BudgetEra, MeterKey};
use crate::persistence::facade::{CoreStore, Limits};
use crate::real_store::memory_backend::MemoryBackend;

const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 86_400 * 19_675;
const BUCKET: &str = "group:widgets@day";
const LANE: &str = "widget-plane/runs";
const MEMBER: &str = "key-widget-1";
const INSTANCE: &str = "widget-plane";
const REFERENCE: [u8; 16] = *b"run-of-widgets-1";
/// An audit line row (not money's): the audit-on variant writes it on the same Store.
const AUDIT: [u8; 16] = *b"test.audit.line\0";
/// Bound on any wait, so a tick that never decides fails instead of hanging.
const PATIENCE: Duration = Duration::from_secs(60);

/// The memory Store, keeping every candidate it receives, able to park every commit until
/// released (so two nodes both send before either applies).
struct Seen {
    inner: MemoryBackend,
    sent: Mutex<Vec<PreparedCandidate>>,
    paused: AtomicBool,
    released: tokio::sync::Notify,
    /// The commit bound this store DECLARES (`max_commit_bytes`), if any.
    bound: Option<usize>,
}

impl Seen {
    fn new() -> Arc<Self> {
        Self::declaring(None)
    }
    fn declaring(bound: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBackend::default(),
            sent: Mutex::new(Vec::new()),
            paused: AtomicBool::new(false),
            released: tokio::sync::Notify::new(),
            bound,
        })
    }
    fn sent(&self) -> Vec<PreparedCandidate> {
        self.sent.lock().unwrap().clone()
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

impl PersistenceBackend for Seen {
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
            self.sent.lock().unwrap().push(prepared.clone());
            self.ready().await;
            self.inner.commit(prepared, key).await
        })
    }
}

/// One writer process over `seen`, admitted as a node's boot leaves it (first start published).
async fn store(seen: &Arc<Seen>) -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = seen.clone();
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

async fn writer(store: &Arc<CoreStore>, node: u64) -> MoneyWriter {
    let latch = MoneyLatch::new(
        Duration::from_millis(100),
        1_000_000,
        tokio::time::Instant::now(),
    );
    MoneyWriter::open(Arc::clone(store), node, latch)
        .await
        .expect("a fresh node opens")
}

fn ids(tails: &[MoneyTail]) -> Vec<(TailId, MoneyTail)> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    tails
        .iter()
        .map(|tail| (TailId(NEXT.fetch_add(1, Ordering::Relaxed)), tail.clone()))
        .collect()
}

fn dated() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
}

fn key(segment: Segment) -> CellKey {
    CellKey {
        bucket: BUCKET.into(),
        window: WINDOW,
        segment,
    }
}

/// One finished unit: one request (the create's fee is a request), `widgets` undated widgets.
fn unit(widgets: i128) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_cell(key(Segment::Requests), 1).unwrap();
    tail.add_cell(
        key(Segment::Unit {
            lane: LANE.into(),
            unit: "fee-widgets".into(),
            era: None,
        }),
        widgets,
    )
    .unwrap();
    tail
}

fn run() -> RunId {
    RunId::new(INSTANCE, REFERENCE).unwrap()
}

fn binding() -> RunBinding {
    RunBinding::new(vec![BUCKET.into()], LANE, MEMBER).unwrap()
}

fn meter() -> MeterKey {
    (
        MEMBER.into(),
        19_675,
        LANE.into(),
        "widget-provider".into(),
        0,
        "group:widgets".into(),
        "widget-card-v3".into(),
    )
}

fn reading() -> RunReading {
    RunReading {
        windows: [(BUCKET.to_string(), WINDOW)].into_iter().collect(),
        era: dated(),
        meter: meter(),
    }
}

fn usage(evidence: u8, widgets: i128) -> RunUsage {
    RunUsage {
        run: run(),
        evidence: [evidence; 32],
        units: [("widgets".to_string(), Count::from_micros(widgets))]
            .into_iter()
            .collect(),
    }
}

fn stated(evidence: u8, widgets: i128, node: u64) -> RunTail {
    RunTail::stated(&binding(), &usage(evidence, widgets), &reading(), node).unwrap()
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

fn puts(candidate: &PreparedCandidate) -> Vec<Address> {
    candidate
        .candidate()
        .mutations
        .iter()
        .filter_map(|mutation| match mutation {
            Mutation::Put { address, .. } => Some(address.clone()),
            _ => None,
        })
        .collect()
}

fn absent_predicates(candidate: &PreparedCandidate) -> Vec<Address> {
    candidate
        .candidate()
        .predicates
        .iter()
        .filter(|predicate| {
            matches!(
                predicate.expected,
                busbar_contract::persistence::ExpectedValue::Absent
            )
        })
        .map(|predicate| predicate.address.clone())
        .collect()
}

fn sum(left: RunStats, right: RunStats) -> (u64, u64, u64) {
    (
        left.billed + right.billed,
        left.already_applied + right.already_applied,
        left.refused + right.refused,
    )
}

/// One tick of one node in the join's order: ride, tick, ended.
async fn tick(book: &mut RunBook, money: &mut MoneyWriter, tails: &[MoneyTail]) -> TickOutcome {
    ride(book, money);
    let outcome = tokio::time::timeout(PATIENCE, money.tick(ids(tails)))
        .await
        .expect("the tick decides");
    ended(book, &outcome, None);
    outcome
}

/// Node 7 binds the run (its create, with the create's fee tail) and commits it.
async fn bound_on_seven(store: &Arc<CoreStore>) -> (RunBook, MoneyWriter, MoneyTail) {
    let mut book = RunBook::new();
    let mut money = writer(store, 7).await;
    book.bind(run(), binding());
    let fee = unit(250_000);
    let outcome = tick(&mut book, &mut money, &[fee.clone()]).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(
        book.bound(INSTANCE, &REFERENCE),
        "the binding committed in the money candidate"
    );
    (book, money, fee)
}

/// Design point 1 (IX-D ledger NEEDS AT THE JOIN): a run's final stated on TWO nodes at once.
/// Both nodes send their candidate before either applies; each carries its receipt row
/// (`Absent`), the run tail's deltas and its own `W`. One applies the run; the other's receipt
/// conflicts, is judged alone (same digest: already applied) and its node's own tail still
/// commits in the same tick. The run is billed once, the ordinary tails each once.
#[tokio::test]
async fn a_final_stated_on_two_nodes_at_once_rides_one_candidate_with_w_and_bills_once() {
    let seen = Seen::new();
    let left_store = store(&seen).await;
    let right_store = store(&seen).await;
    let (mut left, mut left_money, fee) = bound_on_seven(&left_store).await;
    let mut right = RunBook::new();
    let mut right_money = writer(&right_store, 8).await;

    left.close(stated(1, 3_000_000, 7));
    right.close(stated(2, 3_000_000, 8));
    ride(&mut left, &mut left_money);
    ride(&mut right, &mut right_money);
    let from = seen.sent().len();
    let ordinary = unit(250_000);
    seen.pause(true);
    let release = async {
        while seen.sent().len() < from + 2 {
            tokio::task::yield_now().await;
        }
        seen.pause(false);
    };
    let (a, b, ()) = tokio::time::timeout(PATIENCE, async {
        tokio::join!(
            left_money.tick(ids(&[ordinary.clone()])),
            right_money.tick(ids(&[ordinary.clone()])),
            release
        )
    })
    .await
    .expect("both ticks decide");
    ended(&mut left, &a, None);
    ended(&mut right, &b, None);

    assert_eq!(
        (a.end.clone(), b.end.clone()),
        (TickEnd::Applied, TickEnd::Applied)
    );
    assert_eq!(a.committed.len(), 1, "node 7's own tail committed");
    assert_eq!(b.committed.len(), 1, "node 8's own tail committed");
    assert_eq!(
        sum(left.stats(), right.stats()),
        (1, 1, 0),
        "billed once, already applied once, nothing refused"
    );

    let receipt = receipt_address(&run()).unwrap();
    let carrying: Vec<PreparedCandidate> = seen.sent()[from..]
        .iter()
        .filter(|candidate| puts(candidate).contains(&receipt))
        .cloned()
        .collect();
    assert_eq!(
        carrying.len(),
        2,
        "each node sent the receipt once, in its money candidate"
    );
    for candidate in &carrying {
        let written = puts(candidate);
        assert!(
            written.contains(&watermark_address(7).unwrap())
                || written.contains(&watermark_address(8).unwrap()),
            "the receipt rides the same candidate as its node's W"
        );
        assert!(
            absent_predicates(candidate).contains(&receipt),
            "the receipt is written Absent"
        );
        assert!(
            written.len() > 2,
            "the run tail's deltas ride with the receipt and W"
        );
    }

    let run_money = vec![stated(1, 3_000_000, 7).tail().clone()];
    let all: Vec<MoneyTail> = [fee, ordinary.clone(), ordinary]
        .into_iter()
        .chain(run_money)
        .collect();
    assert_eq!(
        stored(&left_store).await,
        expected(all.iter()),
        "the run once, every ordinary tail once"
    );
    let rows = read_rows(&left_store, vec![receipt]).await.unwrap();
    assert!(rows[0].is_some(), "one receipt row");
    assert_eq!(
        read_watermark(&left_store, 7).await.unwrap().map(|w| w.seq),
        Some(2)
    );
    assert_eq!(
        read_watermark(&left_store, 8).await.unwrap().map(|w| w.seq),
        Some(1)
    );
}

/// The variant: node 8 states ANOTHER final for the run. It is refused (coded, counted), nothing
/// is billed twice or replaced, and node 8's own tail commits in the same tick.
#[tokio::test]
async fn another_final_on_a_second_node_is_refused_and_its_node_tail_still_commits() {
    let seen = Seen::new();
    let left_store = store(&seen).await;
    let right_store = store(&seen).await;
    let (mut left, mut left_money, fee) = bound_on_seven(&left_store).await;
    let mut right = RunBook::new();
    let mut right_money = writer(&right_store, 8).await;
    left.close(stated(1, 3_000_000, 7));
    let a = tick(&mut left, &mut left_money, &[]).await;
    assert_eq!(a.end, TickEnd::Applied);
    right.close(stated(2, 9_000_000, 8));
    let ordinary = unit(250_000);
    let b = tick(&mut right, &mut right_money, &[ordinary.clone()]).await;
    assert_eq!(b.end, TickEnd::Applied, "{b:?}");
    assert_eq!(
        b.committed.len(),
        1,
        "node 8's own tail commits in the same tick"
    );
    assert_eq!(right.stats().refused, 1, "the other final is refused");
    assert_eq!(left.stats().billed, 1);
    let all = [fee, ordinary, stated(1, 3_000_000, 7).tail().clone()];
    assert_eq!(stored(&left_store).await, expected(all.iter()));
}

/// IX-D CHANGE 5: a rider end below RUN_RIDER_IDS is another owner's (a correction); it is never
/// told to the run book, so it can never mark a run bound or billed.
#[tokio::test]
async fn a_correction_riders_end_is_never_told_to_the_run_book() {
    let seen = Seen::new();
    let store = store(&seen).await;
    let mut book = RunBook::new();
    let mut money = writer(&store, 9).await;
    book.bind(run(), binding());
    ride(&mut book, &mut money);
    assert_eq!(book.riding(), 1);
    let foreign = TickOutcome {
        chunks: 0,
        committed: Vec::new(),
        refused: Vec::new(),
        riders: vec![RiderEnd::Committed(RiderId(RUN_RIDER_IDS - 1))],
        end: TickEnd::Applied,
        watermark: money.watermark(),
    };
    ended(&mut book, &foreign, None);
    assert_eq!(book.riding(), 1, "the book's own rider still rides");
    assert!(!book.bound(INSTANCE, &REFERENCE));
}

/// Design point 8 (amendment D): a run that never completes bills its create fee and nothing
/// else. At its ceiling it is closed ONCE unread (expired), under the same receipt; a late final
/// is already applied and bills nothing.
#[tokio::test]
async fn a_never_terminal_run_bills_its_create_fee_and_a_late_final_bills_nothing() {
    let seen = Seen::new();
    let store = store(&seen).await;
    let (mut book, mut money, fee) = bound_on_seven(&store).await;
    book.close(RunTail::closed(run(), UnreadReason::Expired, [0; 32], 7));
    let closed = tick(&mut book, &mut money, &[]).await;
    assert_eq!(closed.end, TickEnd::Applied);
    book.close(stated(3, 5_000_000, 7));
    let late = tick(&mut book, &mut money, &[]).await;
    assert_eq!(late.end, TickEnd::Applied);
    let stats = book.stats();
    assert_eq!(
        (stats.closed, stats.billed, stats.already_applied),
        (1, 0, 1),
        "closed once; the late final is already applied"
    );
    assert_eq!(
        stored(&store).await,
        expected([fee].iter()),
        "the create fee and nothing else"
    );
}

/// Where audit lines go in one variant: nowhere, a row on the money Store itself, or the kernel's
/// real audit seam (the plane driver's `AuditSink`, `CoreAudit`: the queue the audit chain and
/// every export stream drain; IX-J REVIEW 15:53 CHANGE 7, no stand-in vector).
#[derive(Clone, Copy, Debug)]
enum Audit {
    Off,
    SameStore,
    Sink,
}

/// One create and one final, with audit lines written as `audit` says; the Store's bill.
async fn billed_with(audit: Audit) -> BTreeMap<UsageCell, i128> {
    let seen = Seen::new();
    let store = store(&seen).await;
    let line = |store: Arc<CoreStore>, text: &'static str| async move {
        match audit {
            Audit::Off => {}
            Audit::Sink => {
                use crate::plane_driver::AuditSink as _;
                crate::plane_driver::CoreAudit.record(text, INSTANCE, "success", MEMBER);
            }
            Audit::SameStore => {
                let prepared = PreparedCandidate::new(busbar_contract::persistence::Candidate {
                    id: store.next_id().unwrap(),
                    codec: busbar_contract::persistence::CANDIDATE_VERSION,
                    predicates: Vec::new(),
                    mutations: vec![Mutation::Put {
                        address: Address {
                            namespace: AUDIT,
                            key: text.as_bytes().to_vec(),
                        },
                        value: busbar_contract::Secret::new(text.as_bytes().to_vec()),
                    }],
                    time: None,
                    result: busbar_contract::Secret::new(Vec::new()),
                })
                .unwrap();
                let _ = store.submit(prepared).await;
            }
        }
    };
    let (mut book, mut money, _) = bound_on_seven(&store).await;
    line(Arc::clone(&store), "run.created").await;
    book.close(stated(1, 3_000_000, 7));
    let outcome = tick(&mut book, &mut money, &[unit(250_000)]).await;
    assert_eq!(outcome.end, TickEnd::Applied);
    line(Arc::clone(&store), "run.billed").await;
    stored(&store).await
}

/// Design point 10: the money batch stands alone: audit off, written as rows on the money Store
/// itself, or emitted through the kernel's real audit seam (`CoreAudit`, which feeds the audit
/// chain and every export stream): the bills are equal, and they are the create fee, the ordinary
/// tail and the run exactly once. Named for what it proves (IX-J REVIEW 15:53 CHANGE 7): no
/// exporter plugin runs here; it proves no audit path is coupled to the money candidate.
#[tokio::test]
async fn a_runs_bills_are_equal_with_audit_off_on_the_money_store_and_through_the_audit_sink() {
    let off = billed_with(Audit::Off).await;
    let same_store = billed_with(Audit::SameStore).await;
    let sink = billed_with(Audit::Sink).await;
    assert_eq!(
        off, same_store,
        "audit rows on the same Store change no bill"
    );
    assert_eq!(
        off, sink,
        "audit through the kernel's audit seam changes no bill"
    );
    let all = [
        unit(250_000),
        unit(250_000),
        stated(1, 3_000_000, 7).tail().clone(),
    ];
    assert_eq!(off, expected(all.iter()), "the run is billed, once");
}

/// Design point 7: a run's usage is real spend: posted in full even past the creator's cap, and
/// the cap then refuses the next create on this node (the node's admission view is told by
/// `ended`, once, when the final commits).
#[tokio::test]
async fn a_final_past_a_cap_is_posted_in_full_and_the_next_create_is_refused() {
    use crate::config::groups::{GroupCfg, LimitCfg};
    use crate::cost::CostBasis;
    use crate::governance::units::{install_unit_sums, UnitSum};
    use crate::governance::{GovState, VirtualKey};
    use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

    const PLANE: &str = "ixj-run-cap-plane";
    const SUM: &str = "ixj_run_widget_points";
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: PLANE.into(),
        fallback: false,
        classes: vec!["widgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
    let lane = format!("{PLANE}{PLANE_LANE_SEP}runs");
    let limit: LimitCfg =
        busbar_contract::yaml::from_str(&format!("{{ budget: 100, of: {SUM}, per: month }}"))
            .expect("the limit parses");
    let cost = CostBasis::resolve_parts(
        None,
        0,
        &BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: vec![limit],
                ..Default::default()
            },
        )]),
    );
    let creator = Arc::new(VirtualKey {
        id: MEMBER.into(),
        generation_hash: format!("h:{MEMBER}"),
        name: MEMBER.into(),
        enabled: true,
        group: Some("g".into()),
        revision: 1,
        ..Default::default()
    });
    let gov = GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs");
    gov.try_admit(&cost, &creator, "", NOW)
        .expect("the create is admitted under its cap");

    let seen = Seen::new();
    let store = store(&seen).await;
    let mut book = RunBook::new();
    let mut money = writer(&store, 7).await;
    let bucket = cost.groups()[0].buckets[0].bucket_id.clone();
    let window = crate::governance::budget_window("month", NOW);
    let payer = RunBinding::new(vec![bucket.clone()], &lane, MEMBER).unwrap();
    book.bind(run(), payer.clone());
    let _ = tick(&mut book, &mut money, &[]).await;
    let meter: MeterKey = (
        MEMBER.into(),
        19_675,
        lane.clone(),
        "widget-provider".into(),
        0,
        "g".into(),
        "widget-card-v3".into(),
    );
    let reading = RunReading {
        windows: [(bucket.clone(), window)].into_iter().collect(),
        era: None,
        meter,
    };
    let past_cap = RunUsage {
        run: run(),
        evidence: [4; 32],
        units: [("widgets".to_string(), crate::governance::whole_count(150))]
            .into_iter()
            .collect(),
    };
    book.close(RunTail::stated(&payer, &past_cap, &reading, 7).unwrap());
    ride(&mut book, &mut money);
    let outcome = money.tick(ids(&[])).await;
    assert_eq!(outcome.end, TickEnd::Applied);
    // IX-J REVIEW 15:53 CHANGE 2: the view takes the run tail's own cells (no key, no `now`).
    let spend = GovSpend { gov: &gov };
    // IX-J REVIEW 15:53 BLOCKER (double bill): the admission view is raised with NO tail and NO
    // metering row. Under a held seam capture (production builds tails), telling the committed
    // final to the view builds nothing: the spend is already in the store, once, in the same
    // candidate as its receipt.
    let metering = gov.pending_metering_totals().0;
    let capture = crate::governance::batch::seam::capture();
    ended(&mut book, &outcome, Some(&spend));
    let built = capture.take();
    drop(capture);
    assert!(
        built.is_empty(),
        "the committed final emitted no second tail through the seam: {} built",
        built.len()
    );
    assert_eq!(book.stats().billed, 1, "the final is billed");
    assert_eq!(
        gov.pending_metering_totals().0,
        metering,
        "and no second metering row"
    );

    let posted = read_bucket(&store, &bucket, window)
        .await
        .unwrap()
        .sum()
        .unwrap();
    let widgets = UsageCell {
        bucket: bucket.clone(),
        window,
        lane: lane.clone(),
        counter: crate::governance::persistence::node_cells::Counter::Unit("widgets".into()),
        era: String::new(),
    };
    assert_eq!(
        posted.get(&widgets),
        Some(&crate::governance::whole_count(150).micros()),
        "posted in full, past the cap: no clamp, no estimate"
    );
    let _ = tick(&mut book, &mut money, &[]).await;
    assert_eq!(
        read_bucket(&store, &bucket, window)
            .await
            .unwrap()
            .sum()
            .unwrap(),
        posted,
        "billed once: the next tick writes no second set of rows"
    );
    assert!(
        gov.try_admit(&cost, &creator, "", NOW).is_err(),
        "the cap refuses the next create"
    );
}

/// IX-D REVIEW 15:26 CHANGE 3 (join): the run's expiry close meets its RIDING final and is
/// consumed by it; that final is then refused alone (Unwritable). No receipt exists, so the run
/// is closed at its ceiling like any other: StoreWork hands it out again (one owner of expiry),
/// its unread close commits, and its live slot frees.
#[tokio::test]
async fn a_final_refused_alone_still_closes_at_the_ceiling_and_frees_its_slot() {
    use crate::host_work::{RecoveryBinding, WorkBounds, RUN_CLOSE_MARGIN_MS};
    use crate::plane_driver::port_auth::subject_identity;
    use crate::plane_driver::port_intents::Namespace;
    use crate::plane_driver::port_work::Binder;

    const OPENED: u64 = 1_000_000;
    let clock = Arc::new(AtomicU64::new(OPENED));
    let wall = Arc::clone(&clock);
    let binder: Arc<Binder> = Arc::new(|subject: &str, _: u64| {
        Ok(RecoveryBinding {
            principal: subject.to_owned(),
            generation: "g1".into(),
            created_at: 7,
            expires_at: None,
        })
    });
    let work = Arc::new(
        StoreWork::new(
            crate::real_store::core().await,
            binder,
            Arc::new(move || wall.load(Ordering::SeqCst)),
        )
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        }),
    );
    work.set_recovery_ready(true);
    let lane = RunWorkLane::new(Arc::clone(&work));
    let who = Namespace {
        plugin: "plane-widgets".into(),
        name: INSTANCE.into(),
        instance: 1,
        slot: 0,
    };
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let id = RunId::new(INSTANCE, opening.run()).unwrap();
    let mut book = RunBook::new();
    book.bind(id.clone(), binding());
    let bind = book.board();
    book.rode(bind[0].id, Rode::Committed);
    after_commit(&mut book, &lane).await;
    assert_eq!(lane.run().await.written, 1);
    opening
        .committed(std::time::Instant::now() + PATIENCE)
        .await
        .expect("the run is recorded");

    let usage = RunUsage {
        run: id.clone(),
        evidence: [1; 32],
        units: [("widgets".to_string(), Count::from_micros(3_000_000))]
            .into_iter()
            .collect(),
    };
    book.close(RunTail::stated(&binding(), &usage, &reading(), 7).unwrap());
    let final_ride = book.board();
    assert_eq!(final_ride.len(), 1, "the final rides");

    clock.store(OPENED + 60_000 + RUN_CLOSE_MARGIN_MS, Ordering::SeqCst);
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    assert_eq!(
        expire(&mut book, &work, 7),
        1,
        "handed out once; it meets the riding final"
    );
    assert!(
        book.board().is_empty(),
        "never boarded beside the riding final"
    );
    book.rode(final_ride[0].id, Rode::Refused("TooLarge".into()));
    after_commit(&mut book, &lane).await;
    let _ = lane.run().await;
    assert_eq!(
        book.stats().unwritable,
        1,
        "the final is a lost bill, counted"
    );

    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    assert_eq!(
        expire(&mut book, &work, 7),
        1,
        "no receipt: the run is closed at its ceiling like any other"
    );
    let close = book.board();
    assert_eq!(close.len(), 1);
    book.rode(close[0].id, Rode::Committed);
    after_commit(&mut book, &lane).await;
    let _ = lane.run().await;
    assert_eq!(book.stats().closed, 1, "closed once, unread");
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the closed run freed its slot");
}

/// IX-J REVIEW 15:53 CHANGE 5 (work rows off the money tick): the run work rows live on a store
/// that HANGS (every commit parked) while the money store answers. The money tick's
/// `after_commit` makes no store call: it returns at once, and the money commits go on, tick
/// after tick, past the stall limit, with the latch never stalled. The lane's step (beside the
/// writer) is the one that waits; once the work store answers, the run keeps its exactly-once
/// order: its row is written only after its binding committed, its create may then dispatch,
/// and only its committed receipt settles it (its live slot frees on that step, not before).
#[tokio::test(start_paused = true)]
async fn a_hung_work_store_never_delays_the_money_commit_and_the_run_keeps_its_order() {
    use crate::host_work::{RecoveryBinding, WorkBounds};
    use crate::plane_driver::port_auth::subject_identity;
    use crate::plane_driver::port_intents::Namespace;
    use crate::plane_driver::port_work::Binder;

    let seen = Seen::new();
    let money_store = store(&seen).await;
    let rows = Seen::new();
    let rows_backend: Arc<dyn PersistenceBackend> = rows.clone();
    let binder: Arc<Binder> = Arc::new(|subject: &str, _: u64| {
        Ok(RecoveryBinding {
            principal: subject.to_owned(),
            generation: "g1".into(),
            created_at: 7,
            expires_at: None,
        })
    });
    let work = Arc::new(
        StoreWork::new(
            crate::real_store::core_over(rows_backend).await,
            binder,
            Arc::new(|| 1_000_000),
        )
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        }),
    );
    work.set_recovery_ready(true);
    let lane = RunWorkLane::new(Arc::clone(&work));
    let who = Namespace {
        plugin: "plane-widgets".into(),
        name: INSTANCE.into(),
        instance: 1,
        slot: 0,
    };
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let reference = opening.run();
    let id = RunId::new(INSTANCE, reference).unwrap();

    let latch = MoneyLatch::new(
        Duration::from_millis(100),
        1_000_000,
        tokio::time::Instant::now(),
    );
    let mut money = MoneyWriter::open(Arc::clone(&money_store), 7, Arc::clone(&latch))
        .await
        .expect("a fresh node opens");
    let mut book = RunBook::new();
    book.bind(id.clone(), binding());
    let fee = unit(250_000);
    let bound = tick(&mut book, &mut money, std::slice::from_ref(&fee)).await;
    assert_eq!(bound.end, TickEnd::Applied, "{bound:?}");
    assert!(book.bound(INSTANCE, &reference), "the binding committed");
    after_commit(&mut book, &lane).await;

    // The work store hangs: the lane's step parks on its first commit.
    rows.pause(true);
    let from = rows.sent().len();
    let ordinary: Vec<MoneyTail> = (1..=4).map(|n| unit(n * 1_000)).collect();
    let step = lane.run();
    let ticks = async {
        let mut spins = 0_u32;
        while rows.sent().len() == from {
            spins += 1;
            assert!(spins < 100_000, "the lane's step sends the run's work row");
            tokio::task::yield_now().await;
        }
        for tail in &ordinary {
            tokio::time::advance(Duration::from_secs(1)).await;
            let outcome = tick(&mut book, &mut money, std::slice::from_ref(tail)).await;
            assert_eq!(
                outcome.end,
                TickEnd::Applied,
                "the money commit goes on while the work store hangs: {outcome:?}"
            );
            tokio::time::timeout(Duration::from_millis(100), after_commit(&mut book, &lane))
                .await
                .expect("the money tick never waits for a work-row store call");
            assert!(
                !latch.observe(tokio::time::Instant::now()),
                "the hung work store never feeds the money stall latch"
            );
        }
        assert!(
            latch.limit() < Duration::from_secs(4),
            "the work store hung longer than the stall limit"
        );
        rows.pause(false);
    };
    let (flush, ()) = tokio::join!(step, ticks);
    assert_eq!(
        flush.written, 1,
        "the row is written once the work store answers"
    );
    opening
        .committed(std::time::Instant::now() + PATIENCE)
        .await
        .expect("the run is recorded: its create may dispatch");

    let usage = RunUsage {
        run: id.clone(),
        evidence: [1; 32],
        units: [("widgets".to_string(), Count::from_micros(3_000_000))]
            .into_iter()
            .collect(),
    };
    let fin = RunTail::stated(&binding(), &usage, &reading(), 7).unwrap();
    let run_tail = fin.tail().clone();
    book.close(fin);
    let billed = tick(&mut book, &mut money, &[]).await;
    assert_eq!(billed.end, TickEnd::Applied, "{billed:?}");
    assert_eq!(book.stats().billed, 1);
    after_commit(&mut book, &lane).await;
    assert!(
        work.open_run(&caller, &alice, "/runs/2", 60).is_err(),
        "the live slot is the run's until the lane's step settles its receipt"
    );
    let _ = lane.run().await;
    work.open_run(&caller, &alice, "/runs/3", 60)
        .expect("the committed receipt settled the run and freed its slot");

    let mut all = vec![fee];
    all.extend(ordinary);
    all.push(run_tail);
    assert_eq!(
        stored(&money_store).await,
        expected(all.iter()),
        "every tail and the run billed exactly once"
    );
}

/// IX-D REVIEW 15:26 CHANGE 5, second half: a rider end told to the book for an id it never
/// issued (or one already ended) is COUNTED (`RunStats::unknown`), never ignored; it marks
/// nothing bound or billed. A correction's id (below `RUN_RIDER_IDS`) is another owner's and is
/// never told to the book, so it is not counted here.
#[tokio::test]
async fn a_rider_end_the_book_never_issued_is_counted_not_ignored() {
    use crate::governance::batch::final_flush::commit::Refusal;
    let seen = Seen::new();
    let store = store(&seen).await;
    let money = writer(&store, 9).await;
    let mut book = RunBook::new();
    book.bind(run(), binding());
    let boarded = book.board();
    assert_eq!(boarded.len(), 1);
    let own = boarded[0].id;
    let outcome = |riders: Vec<RiderEnd>| TickOutcome {
        chunks: 0,
        committed: Vec::new(),
        refused: Vec::new(),
        riders,
        end: TickEnd::Applied,
        watermark: money.watermark(),
    };
    ended(
        &mut book,
        &outcome(vec![
            RiderEnd::Committed(RiderId(own.wrapping_add(1) | RUN_RIDER_IDS)),
            RiderEnd::Refused {
                id: RiderId(RUN_RIDER_IDS + 4_242),
                refusal: Refusal::TooLarge,
            },
            RiderEnd::Committed(RiderId(RUN_RIDER_IDS - 1)),
        ]),
        None,
    );
    assert_eq!(
        book.stats().unknown,
        2,
        "two ends of ids the book never issued, counted"
    );
    assert_eq!(book.riding(), 1, "the book's own rider still rides");
    assert!(!book.bound(INSTANCE, &REFERENCE));

    ended(
        &mut book,
        &outcome(vec![RiderEnd::Committed(RiderId(own))]),
        None,
    );
    assert!(
        book.bound(INSTANCE, &REFERENCE),
        "its own end binds the run"
    );
    ended(
        &mut book,
        &outcome(vec![RiderEnd::Committed(RiderId(own))]),
        None,
    );
    assert_eq!(
        book.stats().unknown,
        3,
        "the same end told twice is counted"
    );
    assert_eq!(book.stats().bound, 1, "and binds nothing twice");
}

/// The log lines written while a [`Logs`] is this thread's default subscriber (the coded lines).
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
    fn coded(&self, code: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(code))
            .map(String::from)
            .collect()
    }
}

/// ONE REFUSAL, ONE CODE, AT THE JOIN (designer 1A-switch FREEZE BLOCKER 6 / IX-J REVIEW 15:53
/// CHANGE 6, money doctor's order to IXJ3): a RUN final whose rider alone encodes over the store's
/// DECLARED commit bound is refused by MW's REAL writer (`TooLarge`) and handed to its owner; the
/// run book codes it ONCE (BUSBAR-8035, `Unwritable`, naming the run) and the writer codes it
/// never (no BUSBAR-8036: the writer codes tails only). The ordinary tail beside it commits once,
/// and nothing of the run is written. NEEDS SW-MW2 (money/SW-MW2 8715430faf) at the integration:
/// before it the writer also codes a refused rider's money as 8036, so this is red on IX-J alone.
#[tokio::test]
async fn a_run_rider_the_writer_refuses_is_coded_once_8035_and_never_8036() {
    use crate::governance::batch::final_flush::commit::Refusal;
    let seen = Seen::declaring(Some(80 * 1024));
    let store = store(&seen).await;
    let mut money = writer(&store, 7).await;
    // A chain of long bucket names times many unit classes: the run tail's cells alone encode
    // far over the declared bound.
    let chain: Vec<String> = (0..8)
        .map(|at| format!("group:widgets-{at}-{}@day", "w".repeat(1_500)))
        .collect();
    let wide = RunBinding::new(chain.clone(), LANE, MEMBER).unwrap();
    let usage = RunUsage {
        run: run(),
        evidence: [9; 32],
        units: (0..16)
            .map(|class| {
                (
                    format!("widgets-{class}-{}", "u".repeat(200)),
                    Count::from_micros(1_000_000),
                )
            })
            .collect(),
    };
    let wide_reading = RunReading {
        windows: chain
            .iter()
            .map(|bucket| (bucket.clone(), WINDOW))
            .collect(),
        era: dated(),
        meter: meter(),
    };
    let mut book = RunBook::new();
    book.close(RunTail::stated(&wide, &usage, &wide_reading, 7).unwrap());
    let ordinary = unit(250_000);

    let logs = Logs::default();
    let capture = logs.capture();
    let outcome = tick(&mut book, &mut money, std::slice::from_ref(&ordinary)).await;
    drop(capture);

    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(
        matches!(
            outcome.riders.as_slice(),
            [RiderEnd::Refused {
                refusal: Refusal::TooLarge,
                ..
            }]
        ),
        "the run rider is refused alone and handed to its owner: {:?}",
        outcome.riders
    );
    assert!(outcome.refused.is_empty(), "a rider is not a tail");
    assert_eq!(book.stats().unwritable, 1, "the lost bill is counted");
    let coded = logs.coded("BUSBAR-8035");
    assert_eq!(coded.len(), 1, "its owner codes it once: {coded:?}");
    assert!(
        coded[0].contains(&run().to_string()),
        "the line names the run: {}",
        coded[0]
    );
    let tails = logs.coded("BUSBAR-8036");
    assert!(
        tails.is_empty(),
        "the writer never codes a rider as a tail: {tails:?}"
    );
    assert_eq!(
        stored(&store).await,
        expected([ordinary].iter()),
        "nothing of the run is written; the tail beside it commits once"
    );
}

/// THE LANE IS CAPPED PER STEP (designer 1A-switch 17:17 on the run-once wiring, CHANGE 1
/// "capped per tick"): a step settles at most its cap of receipted runs; the rest stay queued for
/// the next step (the lane re-arms itself), so one step's store calls are bounded however many
/// receipts one money commit decided. The money tick only queues (no store call), so it is not
/// affected by the lane's backlog.
#[tokio::test]
async fn a_lane_settles_at_most_its_cap_in_one_step_and_the_rest_in_the_next() {
    use crate::host_work::RecoveryBinding;
    use crate::plane_driver::port_work::Binder;

    let binder: Arc<Binder> = Arc::new(|subject: &str, _: u64| {
        Ok(RecoveryBinding {
            principal: subject.to_owned(),
            generation: "g1".into(),
            created_at: 7,
            expires_at: None,
        })
    });
    let work = Arc::new(StoreWork::new(
        crate::real_store::core().await,
        binder,
        Arc::new(|| 1_000_000),
    ));
    let lane = RunWorkLane::new(work);
    let receipted: std::collections::BTreeSet<RunId> = (0u64..100)
        .map(|n| {
            let mut reference = *b"run-of-widgets-0";
            reference[8..].copy_from_slice(&(n + 1).to_be_bytes());
            RunId::new(INSTANCE, reference).unwrap()
        })
        .collect();
    lane.queue(std::collections::BTreeSet::new(), receipted);
    let _ = lane.run().await;
    let left = lane.queued().receipted.len();
    assert!(
        left > 0 && left < 100,
        "one step settles at most its cap, the rest stay queued: {left} of 100 left"
    );
    let _ = lane.run().await;
    assert!(
        lane.queued().receipted.is_empty(),
        "the next step takes the rest"
    );
}

/// The cap test's admission view, alone: the key `MEMBER` in group "g", capped at 100 widget
/// points a month on the run lane. No store and no writer: these tests tell the view a committed
/// run tail directly ([`GovSpend`]), as [`ended`] does.
struct Capped {
    gov: crate::governance::GovState,
    cost: crate::cost::CostBasis,
    creator: Arc<crate::governance::VirtualKey>,
    bucket: String,
    lane: String,
}

impl Capped {
    async fn new() -> Self {
        use crate::config::groups::{GroupCfg, LimitCfg};
        use crate::cost::CostBasis;
        use crate::governance::units::{install_unit_sums, UnitSum};
        use crate::governance::{GovState, VirtualKey};
        use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

        // The cap test's own plane and sum (installing an equal sum again is a no-op).
        const PLANE: &str = "ixj-run-cap-plane";
        const SUM: &str = "ixj_run_widget_points";
        install_unit_sums(vec![UnitSum {
            name: SUM.into(),
            plane: PLANE.into(),
            fallback: false,
            classes: vec!["widgets".into()].into_boxed_slice(),
        }])
        .expect("the fixture sum installs");
        let lane = format!("{PLANE}{PLANE_LANE_SEP}runs");
        let limit: LimitCfg =
            busbar_contract::yaml::from_str(&format!("{{ budget: 100, of: {SUM}, per: month }}"))
                .expect("the limit parses");
        let cost = CostBasis::resolve_parts(
            None,
            0,
            &BTreeMap::from([(
                "g".to_string(),
                GroupCfg {
                    parent: None,
                    enabled: true,
                    limits: vec![limit],
                    ..Default::default()
                },
            )]),
        );
        let creator = Arc::new(VirtualKey {
            id: MEMBER.into(),
            generation_hash: format!("h:{MEMBER}"),
            name: MEMBER.into(),
            enabled: true,
            group: Some("g".into()),
            revision: 1,
            ..Default::default()
        });
        let gov = GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("native Store constructs");
        let bucket = cost.groups()[0].buckets[0].bucket_id.clone();
        Self {
            gov,
            cost,
            creator,
            bucket,
            lane,
        }
    }

    /// A create admitted (or refused) at `now`.
    fn admit(&self, now: u64) -> bool {
        self.gov
            .try_admit(&self.cost, &self.creator, "", now)
            .is_ok()
    }

    /// A committed run tail: `widgets` whole widgets on the run lane of `window`, undated.
    fn final_of(&self, window: u64, widgets: u64) -> MoneyTail {
        let mut tail = MoneyTail::new();
        tail.add_cell(
            CellKey {
                bucket: self.bucket.clone(),
                window,
                segment: Segment::Unit {
                    lane: self.lane.clone(),
                    unit: "widgets".into(),
                    era: None,
                },
            },
            crate::governance::whole_count(widgets).micros(),
        )
        .expect("the run tail's cell");
        tail
    }

    /// The bucket's cell as the view holds it now: its window, its widgets (count and flushed
    /// watermark) on the run lane, and the same for its correction branch's accepted copy.
    fn held(&self) -> (u64, (i128, i128), Option<(u64, (i128, i128))>) {
        let cells = self.gov.budget.read(&self.bucket);
        let cell = cells
            .get(self.bucket.as_str())
            .expect("the bucket's cell is held");
        let widgets = |cell: &crate::governance::BudgetCell| {
            let of = |counts: &BTreeMap<String, Count>| {
                counts.get("widgets").map_or(0, |count| count.micros())
            };
            cell.lanes
                .iter()
                .filter(|row| *row.lane == *self.lane && row.cohort() == BudgetEra::from(0))
                .fold((0, 0), |(cur, flushed), row| {
                    (cur + of(&row.cur), flushed + of(&row.flushed))
                })
        };
        (
            cell.window_start,
            widgets(cell),
            cell.correction
                .as_deref()
                .map(|branch| (branch.accepted.window_start, widgets(&branch.accepted))),
        )
    }
}

/// IX-J REVIEW 17:17 BLOCKER (own run spend never enters the view): the bucket's cell is still on
/// an EARLIER window (its last create was admitted in W1) when the run's final for W2 commits.
/// The view rolls the cell to W2 (the roll the cold-read merge takes) and raises it there, so the
/// next create in W2 is refused by that run's spend now, not after a restart.
#[tokio::test]
async fn a_committed_final_for_a_later_window_rolls_the_cell_and_the_cap_refuses_the_next_create() {
    let capped = Capped::new().await;
    assert!(
        capped.admit(NOW),
        "the create is admitted under its cap in W1"
    );
    let later = NOW + 31 * 86_400;
    let (w1, w2) = (
        crate::governance::budget_window("month", NOW),
        crate::governance::budget_window("month", later),
    );
    assert!(w2 > w1, "the fixture's second month is a later window");
    assert_eq!(capped.held().0, w1, "the cell is on W1");

    let spend = GovSpend { gov: &capped.gov };
    let untaken = spend.spent(&capped.final_of(w2, 150));
    assert_eq!(untaken, 0, "the view takes the W2 final's cell");
    let spent = crate::governance::whole_count(150).micros();
    assert_eq!(
        capped.held(),
        (w2, (spent, spent), None),
        "rolled to W2 and raised there, count and flushed watermark together (no debt)"
    );
    assert!(
        !capped.admit(later),
        "the cap refuses the next create in W2 by the run's own spend"
    );
}

/// IX-J REVIEW 17:17 BLOCKER: a cell carrying an unresolved correction branch is raised in BOTH
/// copies (whichever the correction resolves to keeps the run's spend), still with no debt.
#[tokio::test]
async fn a_committed_final_raises_both_copies_of_a_cell_under_a_correction() {
    let capped = Capped::new().await;
    assert!(capped.admit(NOW), "the create is admitted under its cap");
    let window = crate::governance::budget_window("month", NOW);
    {
        let mut cells = capped.gov.budget.write(&capped.bucket);
        let cell = cells
            .get_mut(capped.bucket.as_str())
            .expect("the admitted cell");
        let mut accepted = cell.clone();
        accepted.correction = None;
        cell.correction = Some(Box::new(crate::governance::CorrectionBranch {
            op_id: busbar_contract::records::OpId::from_parts(7, 1),
            window,
            accepted,
        }));
    }

    let spend = GovSpend { gov: &capped.gov };
    let untaken = spend.spent(&capped.final_of(window, 150));
    assert_eq!(untaken, 0, "the view takes the final under the correction");
    let spent = crate::governance::whole_count(150).micros();
    assert_eq!(
        capped.held(),
        (window, (spent, spent), Some((window, (spent, spent)))),
        "both copies raised, count and flushed watermark together"
    );
}

/// IX-J REVIEW 17:17 BLOCKER, the one skip: a cell already on a LATER window than the final's is
/// left alone (that window's spend no longer caps anything here); the cell is counted untaken.
#[tokio::test]
async fn a_committed_final_for_an_earlier_window_leaves_a_later_cell_alone() {
    let capped = Capped::new().await;
    let later = NOW + 31 * 86_400;
    assert!(capped.admit(later), "the create is admitted in W2");
    let (w1, w2) = (
        crate::governance::budget_window("month", NOW),
        crate::governance::budget_window("month", later),
    );

    let spend = GovSpend { gov: &capped.gov };
    let untaken = spend.spent(&capped.final_of(w1, 150));
    assert_eq!(untaken, 1, "the W1 cell is not taken: counted");
    assert_eq!(
        capped.held(),
        (w2, (0, 0), None),
        "the W2 cell is unchanged: no roll back, no widgets"
    );
    assert!(capped.admit(later), "W2's cap is untouched by W1's spend");
}

/// The counters recorded while this recorder is the thread's local one, by `name{labels}`.
#[derive(Default)]
struct Counters(Mutex<BTreeMap<String, Arc<AtomicU64>>>);

impl Counters {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for Counters {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// IX-J REVIEW 15:53 CHANGE 4, the metric half (still open at 17:17): the committed run cells
/// this node's admission view did not take are EXPORTED as `busbar_run_spend_unposted_total`, by
/// exactly the number `ended` returns, not only logged.
#[tokio::test]
async fn committed_run_cells_the_view_did_not_take_are_counted_on_the_metric() {
    let seen = Seen::new();
    let store = store(&seen).await;
    let money = writer(&store, 9).await;
    let gov =
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("native Store constructs");
    let mut book = RunBook::new();
    book.close(stated(4, 150_000_000, 9));
    let boarded = book.board();
    assert_eq!(boarded.len(), 1, "the final boards");
    let outcome = TickOutcome {
        chunks: 0,
        committed: Vec::new(),
        refused: Vec::new(),
        riders: vec![RiderEnd::Committed(RiderId(boarded[0].id))],
        end: TickEnd::Applied,
        watermark: money.watermark(),
    };
    let counters = Counters::default();
    let spend = GovSpend { gov: &gov };
    let unposted =
        metrics::with_local_recorder(&counters, || ended(&mut book, &outcome, Some(&spend)));
    assert!(
        unposted > 0,
        "no cell of the run's bucket is held here: its cells are not taken"
    );
    assert_eq!(
        counters.get("busbar_run_spend_unposted_total{}"),
        u64::try_from(unposted).unwrap(),
        "every cell not taken is counted on the metric"
    );
}

/// IX-J REVIEW 19:07 CHANGE 2 (designer 1A-switch): a rider end the book never issued (or one
/// already ended) is counted by the book (`RunStats::unknown`) AND exported as
/// `busbar_run_rider_unknown_total`, by exactly the ends `ended` told the book that named no
/// riding entry; an end below `RUN_RIDER_IDS` is never the book's and is not counted. Red: the
/// count was the book's only, no metric.
#[tokio::test]
async fn a_rider_end_the_book_never_issued_is_counted_on_the_metric() {
    use crate::governance::batch::final_flush::commit::Refusal;
    let seen = Seen::new();
    let store = store(&seen).await;
    let money = writer(&store, 9).await;
    let mut book = RunBook::new();
    book.bind(run(), binding());
    let boarded = book.board();
    assert_eq!(boarded.len(), 1);
    let own = boarded[0].id;
    let outcome = TickOutcome {
        chunks: 0,
        committed: Vec::new(),
        refused: Vec::new(),
        riders: vec![
            RiderEnd::Committed(RiderId(own)),
            RiderEnd::Committed(RiderId(own)),
            RiderEnd::Refused {
                id: RiderId(RUN_RIDER_IDS + 4_242),
                refusal: Refusal::TooLarge,
            },
            RiderEnd::Committed(RiderId(RUN_RIDER_IDS - 1)),
        ],
        end: TickEnd::Applied,
        watermark: money.watermark(),
    };
    let counters = Counters::default();
    metrics::with_local_recorder(&counters, || ended(&mut book, &outcome, None));
    assert_eq!(
        book.stats().unknown,
        2,
        "the second end of its own rider and an id never issued"
    );
    assert_eq!(
        counters.get("busbar_run_rider_unknown_total{}"),
        2,
        "every end the book never issued is counted on the metric"
    );
    assert!(
        book.bound(INSTANCE, &REFERENCE),
        "its own end bound the run"
    );
}
