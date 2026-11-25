// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED (designer 1A-switch DEL-2 round 4, "money behaviour, each owed a PORT, not a
//! retirement"): the exactly-once tests the deletion script removes, each under its SOURCE name,
//! each against what survives the deletion: today's appliers with the seam's capture, THE REAL
//! MONEY WRITER (MW `MoneyWriter`, through [`Node`]), the real Store over a backend with faults
//! injected BELOW the facade, a restart as a new `CoreStore` over the same backend with a FRESH
//! node id, the boot hydrate (`GovState::hydrate_node_budgets`) and, for corrections, the cold
//! correction (`GovState::adjust_usage_exact_action_async`). Every money assertion reads the
//! Store (or the hydrated memory of a restarted process); every expected amount is a literal.
//!
//! Sources (line = the fn at d999427e45):
//! - root durability/unit_checkpoint_tests.rs :319, :556, :993, :1459 (exactly once across a
//!   crash or a lost ack);
//! - governance/tests/unit_checkpoint_book_tests.rs :674 (a replayed unit counted once across
//!   passes), :791 (fails closed: no cap passed on usage that was never counted);
//! - governance/tests/ordinary_flush_unknown_cases.rs :114, :178, :216 (G11: one write per tick;
//!   a lost ack charges once; a refused write is retried and charged once), :430 (an old unknown
//!   before a restart, fresh usage after it);
//! - governance/tests/budget_flusher_recovery_cases.rs :10 and root
//!   kernel_application/recovery_flusher_actual.rs :250 (a correction that never landed re-runs
//!   once, under the CURRENT cost);
//! - governance/tests/metering_flush_custody.rs :252 (a refused metering write keeps its exact
//!   provenance);
//! - governance/tests/recovery_tests.rs :751 (an unknown chunk of a count beyond i64).
//!
//! RULED CHANGES the ports keep to (MONEY-COLD-PATH-BUILD section 1 and the no-adoption ruling,
//! ledger-M10-DEL): a unit still OPEN when its process dies is not charged after the restart
//! (what never left the process; `ported_recovery::units_piled_up_before_a_restart_are_charged_once_after_it`);
//! a later process never resends or adopts a dead node's batch (its id is refused `NotFresh`); so
//! there is no quarantine, no recovery verdict and no admission held for one. Where a source
//! asserted a mechanism of those (an Intent, a LandedUnknown, a verdict, a revision), the port
//! asserts the money property it protected on the cold path, named in each doc.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::count::Count;
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, ExpectedValue, Failure,
    Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::records::MeteringDelta;
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::RawRateEra;

use super::ported_support::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{
    read_watermark, MoneyCommitError, MONEY_WATERMARK,
};
use crate::governance::batch::{metering_totals, seam, MoneyTail, Segment, TailEvent};
use crate::governance::state::ledger_adjust::Adjustment;
use crate::governance::{metering_bucket, GovState, LimitBlocked};
use crate::off_path::governance::correction_candidate::correction_targets;
use crate::off_path::governance::correction_rows::read_ledger_cell;
use crate::off_path::governance::persistence::node_cells::{Counter, MeterCell};
use crate::persistence::facade::CoreStore;
use crate::plane_driver::{EndPost, MoneySeam, PlaneMoney};
use crate::teller::{Ended, UnitCtx};

// ---- THE PROBE: the ported Faults backend, plus a round-trip count and plain refusals. ----

/// [`Faults`] (scripted answers to money batches, every money batch kept) behind a probe that
/// counts every store round trip, can refuse money batches plainly before any effect
/// (`Failure::Refused`), and can answer every OTHER commit unknown with nothing applied (a
/// correction's candidate).
#[derive(Default)]
struct Probe {
    faults: Faults,
    calls: AtomicU64,
    refuse_money: AtomicUsize,
    refused: AtomicUsize,
    lose_others: AtomicBool,
}

impl Probe {
    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
    fn tally(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

/// A money batch: guarded by `Exact(previous W)` on a watermark row (the fresh-node take is
/// `Absent`), the shape `Faults` scripts.
fn money_batch(prepared: &PreparedCandidate) -> bool {
    prepared.candidate().predicates.iter().any(|predicate| {
        predicate.address.namespace == MONEY_WATERMARK.0
            && matches!(predicate.expected, ExpectedValue::Exact(_))
    })
}

impl PersistenceBackend for Probe {
    fn info(&self) -> BackendInfo {
        self.faults.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.tally();
        self.faults.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.tally();
        self.faults.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.tally();
        self.faults.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.faults.max_commit_bytes()
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        self.tally();
        if money_batch(&prepared) {
            let refuse = self
                .refuse_money
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if refuse {
                self.refused.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async { Err::<Decision, Failure>(Failure::Refused) });
            }
        } else if self.lose_others.load(Ordering::SeqCst) {
            return Box::pin(async { Err::<Decision, Failure>(Failure::Unknown) });
        }
        self.faults.commit(prepared, key)
    }
}

/// A fresh Store over a [`Probe`], admitted as a node's boot leaves it.
async fn probe_store() -> (Arc<CoreStore>, Arc<Probe>) {
    let probe = Arc::new(Probe::default());
    let store = restarted(&probe).await;
    (store, probe)
}

/// THE RESTART: a new process's Store over the same backend.
async fn restarted(probe: &Arc<Probe>) -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = probe.clone();
    crate::writer_takeover::started_over(backend).await
}

struct Silent;
impl EndPost for Silent {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

/// Today's appliers over `store` under `cost` (a new process's GovState), for [`KEY`].
async fn rig_on(store: &Arc<CoreStore>, cost: Arc<CostBasis>) -> Rig {
    let key = rig().await.other_key(KEY);
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(store), None, None)
            .await
            .expect("native Store constructs"),
    );
    let money = PlaneMoney::new(g.clone(), Arc::new(Silent));
    Rig {
        g,
        money,
        cost,
        key,
        store: Arc::clone(store),
    }
}

/// The priced rig's cost (a budget on every bucket of the chain, widgets and gadgets priced).
async fn priced() -> Arc<CostBasis> {
    priced_rig().await.cost
}

fn limit(metric: LimitMetric, amount: u64, per: LimitWindow) -> LimitCfg {
    LimitCfg {
        of: None,
        metric,
        amount,
        per: Some(per),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

/// The key's group under a parent pool, with `group_limits` on the group.
fn chain_cost(group_limits: Vec<LimitCfg>) -> Arc<CostBasis> {
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: vec![limit(LimitMetric::Requests, 1_000_000, LimitWindow::Day)],
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: group_limits,
                ..Default::default()
            },
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

/// The key's group alone, its budget windowed by `per` (the source's `model(...)` of one group).
fn group_cost(per: LimitWindow) -> Arc<CostBasis> {
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![limit(LimitMetric::Requests, 1_000_000, per)],
            ..Default::default()
        },
    )]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

/// One unit of the plane driver: admitted on [`LANE`] (the admission builds no tail: net at
/// end), `reports` reported in turn, ended with status 200. Its money is EXACTLY ONE unit-end
/// tail; the cells (bucket, window) its admission charged.
fn one_unit(
    r: &Rig,
    capture: &seam::Capture,
    unit: u64,
    reports: &[Vec<busbar_contract::measurement::UnitCount>],
) -> (BTreeSet<(String, u64)>, MoneyTail) {
    let charge = admit(r, unit, LANE);
    assert!(capture.take().is_empty(), "an admission builds no tail");
    for report in reports {
        let _ = r.money.checkpoint(&ctx(unit), report);
    }
    assert!(
        capture.take().is_empty(),
        "a report writes no tail per piece"
    );
    r.money.settle_end(UnitKey::new(unit), 200);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit });
    let buckets = buckets_of(&charge);
    assert!(!buckets.is_empty(), "the unit's chain");
    (buckets, tail)
}

/// Sum of one counter of a bucket-window, across nodes and eras.
async fn counted(store: &CoreStore, bucket: &str, window: u64, counter: &Counter) -> i128 {
    stored_at(store, bucket, window)
        .await
        .iter()
        .filter(|(cell, _)| &cell.counter == counter)
        .map(|(_, n)| *n)
        .sum()
}

/// The stored unit counters of one bucket-window (widgets, gadgets), across nodes and eras.
async fn stored_units(store: &CoreStore, bucket: &str, window: u64) -> BTreeMap<Counter, i128> {
    let mut out = BTreeMap::new();
    for (cell, n) in stored_at(store, bucket, window).await {
        if matches!(cell.counter, Counter::Unit(_)) {
            *out.entry(cell.counter).or_default() += n;
        }
    }
    out.retain(|_, n| *n != 0);
    out
}

fn widgets(micros: i128) -> BTreeMap<Counter, i128> {
    BTreeMap::from([(Counter::Unit("widgets".into()), micros)])
}

/// Every bucket of the unit's chain holds ONE unit: one request, one fee, `units` exactly.
async fn assert_once(
    store: &CoreStore,
    buckets: &BTreeSet<(String, u64)>,
    units: &BTreeMap<Counter, i128>,
    what: &str,
) {
    for (bucket, window) in buckets {
        assert_eq!(
            counted(store, bucket, *window, &Counter::Requests).await,
            1,
            "{what}: {bucket}: the request, once"
        );
        assert_eq!(
            counted(store, bucket, *window, &Counter::BillableRequests).await,
            1,
            "{what}: {bucket}: the fee, once"
        );
        assert_eq!(
            &stored_units(store, bucket, *window).await,
            units,
            "{what}: {bucket}: the units, once"
        );
    }
}

/// The admitted requests the in-memory cell of (bucket, window) holds, if it is loaded.
fn requests_in_memory(g: &GovState, bucket: &str, window: u64) -> Option<u64> {
    let cells = g.budget.read(bucket);
    cells
        .get(bucket)
        .filter(|cell| cell.window_start == window)
        .map(|cell| cell.requests)
}

/// THE RESTARTED PROCESS: the dead nodes' ids are refused `NotFresh`; the boot hydrate (as node
/// `node`) loads each bucket's committed unit into memory ONCE; the fresh node `node` resends
/// nothing over three passes and every pass leaves the Store and the memory unchanged. With
/// `spend`, every budget of the chain spends exactly that at the current rate. Returns the
/// restarted process's GovState.
#[allow(clippy::too_many_arguments)]
async fn restarted_settles_once(
    store: &Arc<CoreStore>,
    probe: &Arc<Probe>,
    cost: &CostBasis,
    dead: &[u64],
    node: u64,
    buckets: &BTreeSet<(String, u64)>,
    units: &BTreeMap<Counter, i128>,
    spend: Option<i64>,
) -> Arc<GovState> {
    for id in dead {
        assert!(
            matches!(
                Node::open(store, *id).await,
                Err(MoneyCommitError::NotFresh)
            ),
            "a restart never reopens the dead node {id}"
        );
    }
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(store), None, None)
            .await
            .expect("constructs"),
    );
    g.hydrate_node_budgets(cost, node, NOW)
        .await
        .expect("the boot hydrate loads the committed cells");
    let key = rig().await.other_key(KEY);
    let memory = |what: &str| {
        for (bucket, window) in buckets {
            assert_eq!(
                requests_in_memory(&g, bucket, *window),
                Some(1),
                "{what}: {bucket}: the committed unit is loaded into memory once"
            );
        }
        if let Some(spend) = spend {
            let states = g.budget_state(cost, &key, NOW);
            assert!(!states.is_empty(), "the chain has budget states");
            for state in &states {
                assert_eq!(
                    state.spend_micros_at_current_rate, spend,
                    "{what}: bucket `{}` spends the unit once",
                    state.bucket_id
                );
            }
        }
    };
    memory("after the hydrate");
    assert_once(store, buckets, units, "after the restart").await;
    let mut fresh = Node::fresh(store, node).await;
    let from = probe.faults.sends().len();
    for pass in 0..3 {
        assert_eq!(fresh.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(fresh.chunks(), 0, "pass {pass}: nothing to send");
        assert_once(store, buckets, units, &format!("pass {pass}")).await;
        memory(&format!("pass {pass}"));
    }
    assert_eq!(
        probe.faults.sends().len(),
        from,
        "the restarted node resends nothing"
    );
    g
}

/// The day's metering rows of [`KEY`] hold one request and exactly `units`.
async fn assert_metered_once(store: &CoreStore, units: &BTreeMap<Counter, i128>) {
    let rows: Vec<_> = metering_totals(store, metering_bucket(NOW))
        .await
        .expect("the metering facade reads")
        .into_iter()
        .filter(|row| row.key_id == KEY)
        .collect();
    assert_eq!(
        rows.iter().map(|row| row.requests).sum::<u64>(),
        1,
        "one metered request: {rows:?}"
    );
    for (counter, micros) in units {
        let Counter::Unit(class) = counter else {
            continue;
        };
        let billed: i128 = rows
            .iter()
            .filter_map(|row| {
                row.usage_units
                    .get(class)
                    .map(|n| Count::from_stored(*n, row.scale).expect("a count").micros())
            })
            .sum();
        assert_eq!(billed, *micros, "{class} metered once: {rows:?}");
    }
}

// ---- root durability/unit_checkpoint_tests.rs ----

/// unit_checkpoint_tests:319. Eight running reports of one unit (0.125 .. 1.0 widgets) COALESCE:
/// no report writes anything per piece, nothing reaches the Store while the unit runs, and the
/// unit's end bills the LAST report (1.0 widget), not their sum, once; a second flush adds
/// nothing. The restarted process (a new Store over the same backend, a fresh node, the boot
/// hydrate) settles it ONCE: the Store holds 1.0 widget, the request and the fee once per bucket
/// (the source's "recovery must not reconstruct admission / duplicate flat fees"), the hydrated
/// memory holds the unit once and spends 1 widget, the metering bills it once, and no pass after
/// the restart adds anything. RULED CHANGE: the source's unit was still running at the crash and
/// its running checkpoint was charged by the restart; on the cold path a unit open at a crash
/// is not charged (module doc), so the port ends the unit before the crash.
#[tokio::test]
async fn actual_store_running_reports_coalesce_and_restart_settles_once() {
    let (store, probe) = probe_store().await;
    let cost = priced().await;
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let reports: Vec<_> = (1..=8u64)
        .map(|n| vec![reported_micros(0, n * 125_000)])
        .collect();
    let charge = admit(&r, 0x70, LANE);
    assert!(capture.take().is_empty(), "an admission builds no tail");
    for report in &reports {
        let _ = r.money.checkpoint(&ctx(0x70), report);
        assert!(capture.take().is_empty(), "reports cannot write per piece");
    }
    let buckets = buckets_of(&charge);
    assert!(!buckets.is_empty(), "the unit's chain");
    for (bucket, window) in &buckets {
        assert_eq!(
            stored_at(&store, bucket, *window).await,
            BTreeMap::new(),
            "{bucket}: a running checkpoint is not a ledger row"
        );
    }
    r.money.settle_end(UnitKey::new(0x70), 200);
    let tail = only(capture.take(), TailEvent::UnitEnd { unit: 0x70 });
    drop(capture);
    let mut node = Node::fresh(&store, 71).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 1, "one batch");
    let last = widgets(1_000_000);
    assert_once(&store, &buckets, &last, "the last report, not the sum").await;
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 0, "a second flush sends nothing");
    assert_once(&store, &buckets, &last, "after a second flush").await;
    drop(node);
    drop(r);
    drop(store);

    let store = restarted(&probe).await;
    restarted_settles_once(
        &store,
        &probe,
        &cost,
        &[71],
        72,
        &buckets,
        &last,
        Some(MICROS_PER_UNIT),
    )
    .await;
    assert_metered_once(&store, &last).await;
}

/// The units the uct terminal sources bill: 0.125 widgets (`work`) and 0.25 gadgets (`input`).
fn terminal_units() -> BTreeMap<Counter, i128> {
    BTreeMap::from([
        (Counter::Unit("widgets".into()), 125_000),
        (Counter::Unit("gadgets".into()), 250_000),
    ])
}

fn terminal_report() -> Vec<busbar_contract::measurement::UnitCount> {
    vec![reported_micros(0, 125_000), reported_micros(1, 250_000)]
}

/// The micro-units of spend the terminal unit costs under [`terminal_cost`]: 0.125 widgets at 8
/// plus 0.25 gadgets at 4, exactly 1 + 1 (whole micro-units, so the restarted process's spend is
/// checked exactly; [`priced`]'s 1 micro-unit per unit would spend a fraction, 0.375).
const TERMINAL_SPEND: i64 = 2;

/// [`priced`]'s chain (a daily request limit and a budget on the key's group and its pool) with
/// widgets priced at 8 and gadgets at 4 micro-units per unit on [`LANE`].
fn terminal_cost() -> Arc<CostBasis> {
    let budgeted = || {
        vec![
            limit(LimitMetric::Requests, 1_000_000, LimitWindow::Day),
            limit(LimitMetric::Budget, 1_000_000_000, LimitWindow::Day),
        ]
    };
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: budgeted(),
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: budgeted(),
                ..Default::default()
            },
        ),
    ]);
    let card = BTreeMap::from([(
        LANE.to_string(),
        crate::config::RateEntryCfg::of([("widgets", 8_000), ("gadgets", 4_000)]),
    )]);
    Arc::new(CostBasis::resolve_parts(Some(&card), 0, &groups))
}

/// unit_checkpoint_tests:556. A unit's terminal money is APPLIED by the Store and its
/// acknowledgement is lost (`Reply::Lost`), then the process dies. The restarted process (fresh
/// node; the dead id refused) charges nothing more: 0.125 widgets and 0.25 gadgets once, the
/// request and fee once, the hydrated memory holds the unit once ("late recovery refreshes the
/// exact hot budget counts"), and the key admits ("refreshes hot targets before unblocking": on
/// the cold path admission is never held for an unknown). The source's LandedUnknown and its
/// `landed` verdict do not exist on the cold path (no adoption ruling).
#[tokio::test]
async fn actual_store_terminal_replay_after_apply_before_ack_does_not_double_charge() {
    let (store, probe) = probe_store().await;
    let cost = terminal_cost();
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x71, &[terminal_report()]);
    drop(capture);
    let mut node = Node::fresh(&store, 73).await;
    probe.faults.script([Reply::Lost]);
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Uncertain);
    assert_once(&store, &buckets, &terminal_units(), "applied, ack lost").await;
    drop(node);
    drop(r);
    drop(store);

    let store = restarted(&probe).await;
    let g = restarted_settles_once(
        &store,
        &probe,
        &cost,
        &[73],
        74,
        &buckets,
        &terminal_units(),
        Some(TERMINAL_SPEND),
    )
    .await;
    let key = rig().await.other_key(KEY);
    g.try_admit(&cost, &key, "", NOW)
        .expect("the restarted process admits: no admission waits on the dead node's batch");
}

/// unit_checkpoint_tests:993. A terminal that LANDED, whose original operation a later process
/// sees again: on the cold path the dead node's exact batch handed to the restarted Store again
/// (the re-selected original). It charges nothing: 0.125 widgets and 0.25 gadgets once, before
/// and after the restarted node's passes ("landed posts nothing"). The source's verdict verb
/// does not exist on the cold path.
#[tokio::test]
async fn actual_store_removed_terminal_resolves_landed_without_charging_again() {
    let (store, probe) = probe_store().await;
    let cost = terminal_cost();
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x72, &[terminal_report()]);
    drop(capture);
    let mut node = Node::fresh(&store, 75).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    let before: Vec<_> = {
        let mut all = Vec::new();
        for (bucket, window) in &buckets {
            all.push(stored_at(&store, bucket, *window).await);
        }
        all
    };
    let sent = probe.faults.sent();
    assert_eq!(sent.len(), 1, "one batch");
    drop(node);
    drop(r);
    drop(store);

    let store = restarted(&probe).await;
    let _ = store.submit_traced(sent[0].clone()).await;
    let mut after = Vec::new();
    for (bucket, window) in &buckets {
        after.push(stored_at(&store, bucket, *window).await);
    }
    assert_eq!(after, before, "the original seen again posts nothing");
    restarted_settles_once(
        &store,
        &probe,
        &cost,
        &[75],
        76,
        &buckets,
        &terminal_units(),
        Some(TERMINAL_SPEND),
    )
    .await;
}

/// unit_checkpoint_tests:1459. The terminal is applied AND acknowledged (the node's watermark row
/// holds its batch), and the process dies before anything else (the source's post-ACK,
/// pre-delete crash). The restarted process charges nothing more: the dead node's watermark is
/// unchanged, 0.125 widgets and 0.25 gadgets once, and no pass resends.
#[tokio::test]
async fn actual_store_terminal_replay_after_ack_before_delete_uses_settled_receipt() {
    let (store, probe) = probe_store().await;
    let cost = terminal_cost();
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x73, &[terminal_report()]);
    drop(capture);
    let mut node = Node::fresh(&store, 77).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    let head = node.stored_head().await;
    assert!(
        head.is_some(),
        "the acknowledged batch is the node's watermark"
    );
    assert_once(&store, &buckets, &terminal_units(), "acknowledged").await;
    drop(node);
    drop(r);
    drop(store);

    let store = restarted(&probe).await;
    assert_eq!(
        read_watermark(&store, 77)
            .await
            .expect("the watermark reads"),
        head,
        "the dead node's receipt is unchanged"
    );
    restarted_settles_once(
        &store,
        &probe,
        &cost,
        &[77],
        78,
        &buckets,
        &terminal_units(),
        Some(TERMINAL_SPEND),
    )
    .await;
}

// ---- governance/tests/unit_checkpoint_book_tests.rs ----

/// unit_checkpoint_book_tests:674. A unit committed before its process died is "replayed" at boot
/// (the restarted process's hydrate loads it) and must be counted ONCE: by the hydrate, across
/// every flush pass after it (three each), and by a second restarted process too; the Store holds
/// it once (one widget, the request, the fee) and every budget spends one widget.
#[tokio::test]
async fn a_replayed_unit_is_counted_once_across_flush_passes_and_its_settlement() {
    let (store, probe) = probe_store().await;
    let cost = priced().await;
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x74, &[vec![reported(0, 1)]]);
    drop(capture);
    let mut node = Node::fresh(&store, 79).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    drop(node);
    drop(r);
    drop(store);

    let one = widgets(1_000_000);
    let mut dead = vec![79];
    for incarnation in [80u64, 81] {
        let store = restarted(&probe).await;
        restarted_settles_once(
            &store,
            &probe,
            &cost,
            &dead,
            incarnation,
            &buckets,
            &one,
            Some(MICROS_PER_UNIT),
        )
        .await;
        dead.push(incarnation);
    }
}

/// The daily widgets cap on the key's group.
const CAP: u64 = 100;

/// unit_checkpoint_book_tests:791 (fails closed at the bound): no cap is passed on usage that was
/// never counted. A unit served exactly the group's daily cap of widgets ends; at once its counts
/// are where admission reads them (the next admission is refused by the cap), its end tail bills
/// exactly those counts (nothing posted that could never bill), the writer commits them once, and
/// the restarted process's hydrate keeps the cap closed: refused again, the Store holding the
/// cap's widgets once. The source's revision bound does not exist on the cold path (a report
/// replaces the last one: ported_book's
/// `a_unit_whose_reports_run_on_is_still_counted_and_billed_its_last_report_once`).
#[tokio::test]
async fn an_entry_with_no_revision_left_for_its_end_fails_closed() {
    let (store, probe) = probe_store().await;
    let cost = chain_cost(vec![
        limit(LimitMetric::Requests, 1_000_000, LimitWindow::Day),
        limit(LimitMetric::Unit("widgets"), CAP, LimitWindow::Day),
    ]);
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x75, &[vec![reported(0, CAP)]]);
    drop(capture);
    let refused = r.g.try_admit(&r.cost, &r.key, "", NOW).map(drop);
    assert!(
        matches!(refused, Err(LimitBlocked::Limit { .. })),
        "the ended unit's counts close the cap at once: {refused:?}"
    );
    let cap = i128::from(CAP) * 1_000_000;
    for (bucket, window) in &buckets {
        let billed: i128 = tail
            .cells()
            .filter(|(key, _)| &key.bucket == bucket && key.window == *window)
            .filter(
                |(key, _)| matches!(&key.segment, Segment::Unit { unit, .. } if unit == "widgets"),
            )
            .map(|(_, n)| *n)
            .sum();
        assert_eq!(
            billed, cap,
            "{bucket}: the end bills exactly what it counted"
        );
    }
    let mut node = Node::fresh(&store, 82).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    assert_once(&store, &buckets, &widgets(cap), "committed").await;
    drop(node);
    drop(r);
    drop(store);

    let store = restarted(&probe).await;
    let g = restarted_settles_once(
        &store,
        &probe,
        &cost,
        &[82],
        83,
        &buckets,
        &widgets(cap),
        None,
    )
    .await;
    let key = rig().await.other_key(KEY);
    let refused = g.try_admit(&cost, &key, "", NOW).map(drop);
    assert!(
        matches!(refused, Err(LimitBlocked::Limit { .. })),
        "after the restart the cap is still closed: {refused:?}"
    );
}

// ---- governance/tests/ordinary_flush_unknown_cases.rs (G11) ----

const FIRST_INPUT: u64 = 7;
const LATER_INPUT: u64 = 11;

/// ordinary_flush_unknown_cases:114. One ended unit costs ONE money batch in its tick: one send
/// (no extra write per cell), at most 3 store round trips beyond an idle tick (the source's bound:
/// one deduped write is 2), and an idle tick sends nothing. The usage lands once (7 widgets, the
/// request, the fee) and nothing is kept after it (no recovery operation: the writer holds no
/// tail).
#[tokio::test]
async fn an_ordinary_dirty_cell_costs_one_deduped_ledger_write_per_tick() {
    let (store, probe) = probe_store().await;
    let r = rig_on(&store, priced().await).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let mut node = Node::fresh(&store, 84).await;
    let idle_from = probe.calls();
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 0, "an idle tick writes nothing");
    let idle = probe.calls() - idle_from;
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x76, &[vec![reported(0, FIRST_INPUT)]]);
    drop(capture);
    let from = probe.calls();
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    let cost = (probe.calls() - from).saturating_sub(idle);
    assert_eq!(node.chunks(), 1, "the ended unit is written in one batch");
    assert_eq!(probe.faults.sends().len(), 1, "one send");
    assert!(
        cost <= 3,
        "one ended unit cost {cost} store round trips beyond an idle tick ({idle})"
    );
    assert_once(
        &store,
        &buckets,
        &widgets(i128::from(FIRST_INPUT) * 1_000_000),
        "the tick write charges once",
    )
    .await;
    assert_eq!(node.carried(), 0, "nothing is kept for an applied write");
}

/// ordinary_flush_unknown_cases:178. The tick's money batch is committed by the store but its
/// reply is lost: the batch keeps its identity (the writer retains it); the next tick re-drives
/// the IDENTICAL attempt and the Store holds the unit once, never twice; nothing is kept after.
#[tokio::test]
async fn a_lost_ack_on_the_tick_write_charges_once_without_a_recovery_operation() {
    let (store, probe) = probe_store().await;
    let r = rig_on(&store, priced().await).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x77, &[vec![reported(0, FIRST_INPUT)]]);
    drop(capture);
    let once = widgets(i128::from(FIRST_INPUT) * 1_000_000);
    let mut node = Node::fresh(&store, 85).await;
    probe.faults.script([Reply::Lost]);
    assert_eq!(
        node.flush(&[tail]).await.unwrap(),
        Flushed::Uncertain,
        "the lost reply keeps the batch"
    );
    assert_eq!(node.carried(), 1, "the batch is retained");
    assert_once(&store, &buckets, &once, "the store committed it").await;
    assert_eq!(
        node.flush(&[]).await.unwrap(),
        Flushed::Applied,
        "the re-drive settles it"
    );
    assert_once(&store, &buckets, &once, "the re-drive charges nothing more").await;
    let sends = probe.faults.sends();
    assert_eq!(sends.len(), 2, "{sends:?}");
    assert_eq!(sends[0], sends[1], "the re-drive is the identical attempt");
    assert_eq!(node.carried(), 0, "nothing is kept after it");
}

/// ordinary_flush_unknown_cases:216. The store refuses the tick's money batch before any effect:
/// the money stays with the writer (no under-charge), nothing is stored; the next tick writes it
/// once; nothing is kept after.
#[tokio::test]
async fn a_refused_tick_write_is_retried_and_charged_once_without_a_recovery_operation() {
    let (store, probe) = probe_store().await;
    let r = rig_on(&store, priced().await).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, tail) = one_unit(&r, &capture, 0x78, &[vec![reported(0, FIRST_INPUT)]]);
    drop(capture);
    // The cells the tail carries, era included (a plain sum of its cells, not the production fold).
    let carried = expected(std::slice::from_ref(&tail));
    let mut node = Node::fresh(&store, 86).await;
    probe.refuse_money.store(1, Ordering::SeqCst);
    assert_eq!(
        node.flush(&[tail]).await.unwrap(),
        Flushed::Uncertain,
        "the refused write keeps the money"
    );
    assert_eq!(probe.refused.load(Ordering::SeqCst), 1, "refused once");
    assert_eq!(node.carried(), 1, "the money stays with the writer");
    for (bucket, window) in &buckets {
        assert_eq!(
            stored_at(&store, bucket, *window).await,
            BTreeMap::new(),
            "{bucket}: nothing stored"
        );
    }
    assert_eq!(
        node.flush(&[]).await.unwrap(),
        Flushed::Applied,
        "the retry writes it"
    );
    assert_once(
        &store,
        &buckets,
        &widgets(i128::from(FIRST_INPUT) * 1_000_000),
        "the retry charges once",
    )
    .await;
    // THE FEE ERA (1A-switch ruling 24 Nov 20:5x: the era claim of the retired
    // ledger_ownership_cases correction_hydration_preserves_an_older_inflight_eras_retry_and_group_owner):
    // the retried write stores each bucket's one fee under the era the tail charged it to, no
    // other era, never undated in its place.
    for (bucket, window) in &buckets {
        let fee_eras: Vec<(String, i128)> = carried
            .iter()
            .filter(|(cell, _)| {
                cell.bucket == *bucket
                    && cell.window == *window
                    && cell.counter == Counter::BillableRequests
            })
            .map(|(cell, n)| (cell.era.clone(), *n))
            .collect();
        assert_eq!(
            fee_eras.iter().map(|(_, n)| *n).sum::<i128>(),
            1,
            "{bucket}: the tail carries one fee"
        );
        let stored_fee_eras: Vec<(String, i128)> = stored_at(&store, bucket, *window)
            .await
            .into_iter()
            .filter(|(cell, n)| cell.counter == Counter::BillableRequests && *n != 0)
            .map(|(cell, n)| (cell.era, n))
            .collect();
        assert_eq!(
            stored_fee_eras, fee_eras,
            "{bucket}: the retried write keeps the fee's era"
        );
    }
    assert_eq!(node.carried(), 0, "nothing is kept after it");
}

/// ordinary_flush_unknown_cases:430. An old process's write ends unknown (applied, reply lost)
/// and the process dies; the restarted process (fresh node, the dead id refused, the boot
/// hydrate) carries on: its fresh positive usage posts at once (7 + 11 widgets, two requests),
/// and a dependent negative of the old 7 posts too, leaving exactly the later 11. The source's
/// quarantine of the old unknown and its `landed` verdict do not exist on the cold path (no
/// adoption ruling): the old write is in the Store once, which is what its verdict proved.
#[tokio::test]
async fn ordinary_product_flush_quarantines_old_unknown_and_continues_fresh_positive_usage() {
    let (store, probe) = probe_store().await;
    let cost = priced().await;
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let (buckets, first) = one_unit(&r, &capture, 0x79, &[vec![reported(0, FIRST_INPUT)]]);
    drop(capture);
    let mut node = Node::fresh(&store, 87).await;
    probe.faults.script([Reply::Lost]);
    assert_eq!(
        node.flush(std::slice::from_ref(&first)).await.unwrap(),
        Flushed::Uncertain
    );
    assert_once(
        &store,
        &buckets,
        &widgets(i128::from(FIRST_INPUT) * 1_000_000),
        "the old write landed, its reply lost",
    )
    .await;
    drop(node);
    drop(r);
    drop(store);

    let store = restarted(&probe).await;
    assert!(matches!(
        Node::open(&store, 87).await,
        Err(MoneyCommitError::NotFresh)
    ));
    let r = rig_on(&store, cost.clone()).await;
    r.g.hydrate_node_budgets(&r.cost, 88, NOW)
        .await
        .expect("the boot hydrate");
    let mut node = Node::fresh(&store, 88).await;
    let capture = seam::capture();
    let (later_buckets, later) = one_unit(&r, &capture, 0x7a, &[vec![reported(0, LATER_INPUT)]]);
    drop(capture);
    assert_eq!(later_buckets, buckets, "the same chain");
    assert_eq!(node.flush(&[later]).await.unwrap(), Flushed::Applied);
    for (bucket, window) in &buckets {
        assert_eq!(
            counted(&store, bucket, *window, &Counter::Requests).await,
            2,
            "{bucket}: each request once"
        );
        assert_eq!(
            stored_units(&store, bucket, *window).await,
            widgets(i128::from(FIRST_INPUT + LATER_INPUT) * 1_000_000),
            "{bucket}: the fresh positive posted"
        );
    }
    let mut negative = MoneyTail::new();
    for (key, delta) in first.cells() {
        if matches!(&key.segment, Segment::Unit { unit, .. } if unit == "widgets") {
            negative
                .add_cell(key.clone(), -*delta)
                .expect("a valid cell");
        }
    }
    assert!(!negative.is_empty(), "the old unit's widgets");
    assert_eq!(node.flush(&[negative]).await.unwrap(), Flushed::Applied);
    for (bucket, window) in &buckets {
        assert_eq!(
            counted(&store, bucket, *window, &Counter::Requests).await,
            2,
            "{bucket}: each request once"
        );
        assert_eq!(
            stored_units(&store, bucket, *window).await,
            widgets(i128::from(LATER_INPUT) * 1_000_000),
            "{bucket}: the later usage alone"
        );
    }
}

// ---- budget_flusher_recovery_cases.rs :10 and recovery_flusher_actual.rs :250 ----

/// The admin action id the operator's correction carries (stable: a retry is the SAME operation).
const ACTION: &str = "del-port-correction-action";

/// The whole widgets the Store's rows hold on [`LANE`] of one bucket-window (THE ONE READER:
/// node rows and correction rows).
async fn widgets_stored(store: &CoreStore, bucket: &str, window: u64) -> i128 {
    let reading = read_ledger_cell(store, bucket, window)
        .await
        .expect("the bucket-window reads")
        .reading()
        .expect("a reading");
    reading
        .plain
        .lanes
        .iter()
        .filter(|lane| lane.lane == LANE)
        .map(|lane| {
            Count::from_stored(
                lane.usage_units.get("widgets").copied().unwrap_or(0),
                lane.scale,
            )
            .expect("a stored count")
            .micros()
                / 1_000_000
        })
        .sum()
}

/// `widgets` whole widgets of [`LANE`] served now to `r`'s key, their tails committed by the
/// fresh node `node` of `r`'s Store.
async fn served_and_committed(r: &Rig, widgets: u64, now: u64, era: u64, node: u64) {
    let capture = seam::capture();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    r.g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        None,
        &BTreeMap::from([("widgets".to_string(), Count::from(widgets))]),
        now,
        RawRateEra::legacy(era),
    )
    .expect("accrued");
    let tails: Vec<MoneyTail> = capture
        .take()
        .into_iter()
        .map(|built| built.tail.expect("the tail was built"))
        .collect();
    drop(capture);
    assert!(!tails.is_empty(), "the counts left in money tails");
    let mut writer = Node::fresh(&r.store, node).await;
    assert_eq!(writer.flush(&tails).await.unwrap(), Flushed::Applied);
}

/// THE MONEY OF BOTH SOURCES. The key's 100 widgets are committed under the OLD cost (its group
/// budgeted per month). A -60 correction (a stable action id) never lands: every send of its
/// candidate is answered unknown with nothing applied; it is not acknowledged and nothing of it
/// is stored; the process dies. Another key's 100 widgets land on the group's DAY bucket under
/// the CURRENT cost (the source's foreign usage). The restarted process re-runs the same
/// correction under the current cost: applied ONCE, on the current targets only: the key's own
/// bucket 40, the day bucket 40, the old month bucket 100 (never corrected under the stale
/// configuration). Run again: already applied, nothing moves. (On the cold path the resume is the
/// caller's retry under the same action id, not a background flusher: the sources' reactor and
/// journal-wait assertions test the removed recovery flusher.)
async fn a_correction_that_never_landed_reruns_once_under_the_current_cost() {
    let (store, probe) = probe_store().await;
    let old = group_cost(LimitWindow::Month);
    let current = group_cost(LimitWindow::Day);
    let now = crate::store::now();
    let era = crate::rate_apply::effective_from_at(crate::store::now_ms());
    let key = rig().await.other_key(KEY);
    let old_targets: BTreeSet<_> = correction_targets(&old, &key, "", now)
        .into_iter()
        .collect();
    let current_targets: BTreeSet<_> = correction_targets(&current, &key, "", now)
        .into_iter()
        .collect();
    let common: Vec<_> = old_targets
        .intersection(&current_targets)
        .cloned()
        .collect();
    let old_only: Vec<_> = old_targets.difference(&current_targets).cloned().collect();
    let current_only: Vec<_> = current_targets.difference(&old_targets).cloned().collect();
    assert_eq!(common.len(), 1, "the key's own bucket: {common:?}");
    assert_eq!(old_only.len(), 1, "the old month bucket: {old_only:?}");
    assert!(old_only[0].0.ends_with("@month"), "{old_only:?}");
    assert_eq!(
        current_only.len(),
        1,
        "the current day bucket: {current_only:?}"
    );
    assert!(current_only[0].0.ends_with("@day"), "{current_only:?}");
    let delta = BTreeMap::from([("widgets".to_string(), Count::from_micros(-60_000_000))]);
    let correction = Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: era,
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };

    // The first process, under the old cost.
    let r = rig_on(&store, old.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    served_and_committed(&r, 100, now, era, 101).await;
    r.store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: KEY.into(),
            bucket: metering_bucket(now),
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: era,
            usage_units: BTreeMap::from([("widgets".to_string(), 100)]),
        })
        .await
        .expect("the day's metering");
    for (bucket, window) in &old_targets {
        assert_eq!(widgets_stored(&store, bucket, *window).await, 100);
    }
    probe.lose_others.store(true, Ordering::SeqCst);
    let adjusted =
        r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some(ACTION))
            .await;
    assert!(
        adjusted.is_err(),
        "a correction whose outcome is unknown is never acknowledged: {adjusted:?}"
    );
    probe.lose_others.store(false, Ordering::SeqCst);
    for (bucket, window) in &old_targets {
        assert_eq!(
            widgets_stored(&store, bucket, *window).await,
            100,
            "{bucket}: nothing of the correction landed"
        );
    }
    drop(r);
    drop(store);

    // Another key's usage under the current cost, on the group's day bucket.
    let store = restarted(&probe).await;
    let foreign = Rig {
        key: rig().await.other_key("vk_foreign_day_usage"),
        ..rig_on(&store, current.clone()).await
    };
    foreign
        .store
        .identity()
        .put_key(&foreign.key)
        .await
        .expect("the foreign key");
    served_and_committed(&foreign, 100, now, era, 102).await;
    drop(foreign);
    for (bucket, window) in &current_only {
        assert_eq!(
            widgets_stored(&store, bucket, *window).await,
            100,
            "{bucket}: the foreign day usage"
        );
    }

    // The restarted process, under the current cost, re-runs the same correction.
    let r = rig_on(&store, current.clone()).await;
    r.g.hydrate_node_budgets(&r.cost, 103, now)
        .await
        .expect("the boot hydrate");
    for pass in 0..2 {
        let outcome =
            r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some(ACTION))
                .await
                .expect("the correction reads");
        assert_eq!(
            outcome,
            Ok(()),
            "pass {pass}: applied (then already applied)"
        );
        for (bucket, window) in &common {
            assert_eq!(
                widgets_stored(&store, bucket, *window).await,
                40,
                "pass {pass}: {bucket}: 100 - 60, once"
            );
        }
        for (bucket, window) in &current_only {
            assert_eq!(
                widgets_stored(&store, bucket, *window).await,
                40,
                "pass {pass}: {bucket}: the current cost's day bucket is corrected once"
            );
        }
        for (bucket, window) in &old_only {
            assert_eq!(
                widgets_stored(&store, bucket, *window).await,
                100,
                "pass {pass}: {bucket}: the old month bucket is never corrected under the stale \
                 configuration"
            );
        }
    }
}

/// budget_flusher_recovery_cases:10: see
/// [`a_correction_that_never_landed_reruns_once_under_the_current_cost`].
#[tokio::test]
async fn live_flusher_resumes_not_landed_with_current_cost_without_blocking_reactor() {
    a_correction_that_never_landed_reruns_once_under_the_current_cost().await;
}

/// recovery_flusher_actual:250 (the root's actual-Store variant of budget_flusher_recovery_cases:10,
/// the same money): see [`a_correction_that_never_landed_reruns_once_under_the_current_cost`].
#[tokio::test]
async fn actual_root_flusher_resumes_not_landed_using_the_current_cost_without_blocking_reactor() {
    a_correction_that_never_landed_reruns_once_under_the_current_cost().await;
}

// ---- governance/tests/metering_flush_custody.rs ----

/// The stored metering rows of [`KEY`] priced under `version`: counter -> total.
fn meters_of(rows: &BTreeMap<MeterCell, i128>, version: &str) -> BTreeMap<Counter, i128> {
    let mut out = BTreeMap::new();
    for (cell, n) in rows
        .iter()
        .filter(|(cell, _)| cell.key_id == KEY && cell.pricing_version == version)
    {
        *out.entry(cell.counter.clone()).or_default() += *n;
    }
    out
}

/// One metered request of [`KEY`] today priced under `version` (from instant 0), `widgets` units.
fn metered(version: &str, widgets: &str) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_meter(
        meter_identity_at(KEY, metering_bucket(NOW), 0, version),
        meter_delta(1, widgets),
    )
    .expect("a metering row");
    tail
}

/// metering_flush_custody:252. Two rate-card entries with the SAME start: the old entry's
/// metering write is answered unknown (nothing applied); the new entry's usage arrives behind
/// it. The old batch is re-driven IDENTICAL (its exact provenance), then the new one goes in its
/// own batch: 3 sends; two rows, each its own entry's: old 3 widgets and 1 request, new 5 widgets
/// and 1 request, the old row priced from the shared start.
#[tokio::test]
async fn ordinary_refusal_requeues_the_original_exact_provenance() {
    let (store, probe) = probe_store().await;
    let (old, new) = (version_of(3), version_of(4));
    assert_ne!(old, new);
    let mut node = Node::fresh(&store, 104).await;
    probe.faults.script([Reply::Unknown]);
    assert_eq!(
        node.flush(&[metered(&old, "3")]).await.unwrap(),
        Flushed::Uncertain
    );
    assert_eq!(
        meters_of(&stored_meters(&store).await, &old),
        BTreeMap::new(),
        "nothing applied"
    );
    assert_eq!(
        node.flush(&[metered(&new, "5")]).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(
        node.chunks(),
        2,
        "the identical re-drive, then the new batch"
    );
    let sends = probe.faults.sends();
    assert_eq!(sends.len(), 3, "{sends:?}");
    assert_eq!(sends[0], sends[1], "the original's exact attempt");
    assert_ne!(sends[2], sends[0]);
    let rows = stored_meters(&store).await;
    for (version, widgets) in [(&old, "3"), (&new, "5")] {
        let held = meters_of(&rows, version);
        assert_eq!(
            held.get(&Counter::Requests),
            Some(&1),
            "{version}: {held:?}"
        );
        assert_eq!(
            held.get(&Counter::Unit("widgets".into())),
            Some(&micros(widgets)),
            "{version}: {held:?}"
        );
    }
    let versions: BTreeSet<String> = rows
        .keys()
        .filter(|cell| cell.key_id == KEY)
        .map(|cell| cell.pricing_version.clone())
        .collect();
    assert_eq!(
        versions,
        BTreeSet::from([old.clone(), new.clone()]),
        "two rows"
    );
    assert!(
        rows.keys()
            .filter(|cell| cell.key_id == KEY && cell.pricing_version == old)
            .all(|cell| cell.priced_from_ms == 0),
        "the old row keeps its exact provenance"
    );
}

// ---- governance/tests/recovery_tests.rs ----

/// recovery_tests:751. A count beyond i64 (u64::MAX requests: the source split it into chunks)
/// whose first send is answered unknown with nothing applied, and whose re-drive applies with its
/// reply lost before the process dies. Nothing of it is lost and nothing doubled: the Store holds
/// exactly u64::MAX requests, after the restart too, and the restarted node resends nothing.
#[tokio::test]
async fn unknown_chunk_transfers_never_sent_unsigned_remainder_to_fresh_children() {
    let (store, probe) = probe_store().await;
    let big = i128::from(u64::MAX);
    let money = tail_of(&[(cell(BUCKET, Segment::Requests), big)]);
    let once = BTreeMap::from([(usage_at(BUCKET, WINDOW, "", Counter::Requests, None), big)]);
    let mut node = Node::fresh(&store, 105).await;
    probe.faults.script([Reply::Unknown, Reply::Lost]);
    assert_eq!(node.flush(&[money]).await.unwrap(), Flushed::Uncertain);
    assert_eq!(stored(&store, BUCKET).await, BTreeMap::new(), "not applied");
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Uncertain);
    assert_eq!(stored(&store, BUCKET).await, once, "applied, reply lost");
    drop(node);
    drop(store);

    let store = restarted(&probe).await;
    assert!(matches!(
        Node::open(&store, 105).await,
        Err(MoneyCommitError::NotFresh)
    ));
    let mut fresh = Node::fresh(&store, 106).await;
    let from = probe.faults.sends().len();
    for _ in 0..3 {
        assert_eq!(fresh.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(stored(&store, BUCKET).await, once, "exactly u64::MAX, once");
    }
    assert_eq!(probe.faults.sends().len(), from, "nothing resent");
}
