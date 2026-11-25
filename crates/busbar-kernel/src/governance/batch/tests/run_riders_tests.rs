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
}

impl Seen {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryBackend::default(),
            sent: Mutex::new(Vec::new()),
            paused: AtomicBool::new(false),
            released: tokio::sync::Notify::new(),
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

/// Where audit lines go in one variant: nowhere, the same Store, or an exporter.
#[derive(Clone, Copy, Debug)]
enum Audit {
    Off,
    On,
    Exported,
}

/// One create and one final, with audit lines written as `audit` says; the Store's bill.
async fn billed_with(audit: Audit) -> BTreeMap<UsageCell, i128> {
    let seen = Seen::new();
    let store = store(&seen).await;
    let exported = Mutex::new(Vec::<String>::new());
    let line = |store: Arc<CoreStore>, text: &'static str| {
        let exported = &exported;
        async move {
            match audit {
                Audit::Off => {}
                Audit::Exported => exported.lock().unwrap().push(text.into()),
                Audit::On => {
                    let prepared =
                        PreparedCandidate::new(busbar_contract::persistence::Candidate {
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

/// Design point 10: the money batch stands alone: audit off, on (same Store) or exported, the
/// bills are equal, and they are the create fee, the ordinary tail and the run exactly once.
#[tokio::test]
async fn a_runs_bills_are_equal_with_audit_off_on_and_exported() {
    let off = billed_with(Audit::Off).await;
    let on = billed_with(Audit::On).await;
    let exported = billed_with(Audit::Exported).await;
    assert_eq!(off, on, "audit on the same Store changes no bill");
    assert_eq!(off, exported, "audit to an exporter changes no bill");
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
    let key_of = |member: &str| (member == MEMBER).then(|| Arc::clone(&creator));
    let spend = GovSpend {
        gov: &gov,
        cost: &cost,
        key_of: &key_of,
        now: NOW,
    };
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
    let work = StoreWork::new(
        crate::real_store::core().await,
        binder,
        Arc::new(move || wall.load(Ordering::SeqCst)),
    )
    .with_bounds(WorkBounds {
        max_live: 1,
        ..WorkBounds::DEFAULT
    });
    work.set_recovery_ready(true);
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
    assert_eq!(after_commit(&mut book, &work).await.written, 1);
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
    let _ = after_commit(&mut book, &work).await;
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
    let _ = after_commit(&mut book, &work).await;
    assert_eq!(book.stats().closed, 1, "closed once, unread");
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the closed run freed its slot");
}
