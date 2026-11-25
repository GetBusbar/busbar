// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED (designer 1A-switch, owed ports DELPORT-B): four cases of
//! governance/tests/ledger_correction_cases.rs (deleted whole at D4 with the correction custody,
//! the recovery book and its flusher), each under its SOURCE name, each through THE COLD
//! CORRECTION that survives: `GovState::adjust_usage_exact_action_async` (`correct_usage_cold`:
//! one candidate over `NodeCorrectionCells::with_memory`, its operation id stable from the admin
//! action id, its receipt answering AlreadyApplied), over the real Store with faults injected
//! BELOW the facade, usage committed by THE REAL MONEY WRITER ([`Node`]), a restart as a new
//! `CoreStore` over the same backend with a fresh node and the boot hydrate. Every money assertion
//! reads the Store (or a hydrated process's memory); every expected amount is a literal.
//!
//! Sources (line = the fn at d999427e45): ledger_correction_cases.rs :222, :406, :456, :1257.
//!
//! RULED CHANGES the ports keep to (see the module doc of ported_exactly_once.rs; the no-adoption
//! ruling): no correction custody, no recovery verdict, no background recovery flusher, no
//! handoff to a child operation; a correction left unknown is resumed by the CALLER retrying under
//! the same action id, and a restarted node never resends a dead node's batch. Where a source
//! asserted one of those mechanisms, the port asserts the money property it protected, named in
//! each doc.
//!
//! The source's `lose_correction_reply` (the store APPLIES the correction and its reply is lost)
//! is [`Probe::lose_applied`] here: every send of the correction is handed to the store and then
//! answered `Failure::Unknown`, so the call ends unresolved (`Err`) with the correction applied
//! once (the facade re-drives the identical attempt; the receipt predicate keeps it to one effect).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::count::Count;
use busbar_contract::persistence::{
    Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, ExpectedValue,
    Failure, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::records::MeteringDelta;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

use super::ported_support::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{MoneyCommitError, MONEY_WATERMARK};
use crate::governance::batch::{seam, MoneyTail};
use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment};
use crate::governance::{metering_bucket, GovState};
use crate::off_path::governance::correction_candidate::{
    correction_op_id, correction_targets, OTHER_INTENT,
};
use crate::off_path::governance::correction_rows::read_ledger_cell;
use crate::off_path::governance::persistence::ledger::receipt_row_address;
use crate::off_path::governance::persistence::node_cells::Counter;
use crate::persistence::facade::CoreStore;
use crate::plane_driver::{EndPost, PlaneMoney};
use crate::teller::{Ended, UnitCtx};

/// The admin action id the operator's correction carries (stable: a retry is the SAME operation).
const ACTION: &str = "del-port-correction-resume-action";
/// Another admin action (another operation, a fresh receipt).
const OTHER_ACTION: &str = "del-port-correction-resume-other-action";

// ---- THE PROBE: the ported Faults backend, plus a lost correction reply and an outage. ----

/// [`Faults`] (scripted answers to money batches) behind a probe that can APPLY every other commit
/// (a correction's candidate) and then answer it `Failure::Unknown` (the source's
/// `lose_correction_reply`), can take the store down (every read and scan `Unavailable`, every
/// commit `Refused` before any effect), and records each send of the watched correction (the
/// candidate guarding the watched receipt's absence): its attempt id and exact fingerprint.
#[derive(Default)]
struct Probe {
    faults: Faults,
    lose_applied: AtomicBool,
    down: AtomicBool,
    watch: Mutex<Option<Address>>,
    sent: Mutex<Vec<String>>,
}

impl Probe {
    /// Record every send of the correction whose operation is `action`'s.
    fn watch(&self, action: &str) {
        let receipt = receipt_row_address(correction_op_id(Some(action))).expect("an address");
        *self.watch.lock().unwrap() = Some(receipt);
    }

    /// Each send of the watched correction, in order.
    fn sends(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }
}

/// A money batch: guarded by `Exact(previous W)` on a watermark row, the shape `Faults` scripts.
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
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err::<ReadResult, Failure>(Failure::Unavailable) });
        }
        self.faults.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err::<Page, Failure>(Failure::Unavailable) });
        }
        self.faults.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.faults.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.faults.max_commit_bytes()
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err::<Decision, Failure>(Failure::Refused) });
        }
        if money_batch(&prepared) {
            return self.faults.commit(prepared, key);
        }
        let watched = self.watch.lock().unwrap().as_ref().is_some_and(|receipt| {
            prepared
                .candidate()
                .predicates
                .iter()
                .any(|predicate| &predicate.address == receipt)
        });
        if watched {
            self.sent.lock().unwrap().push(format!(
                "{:?} {:?}",
                prepared.candidate().id,
                prepared.fingerprint()
            ));
        }
        if self.lose_applied.load(Ordering::SeqCst) {
            return Box::pin(async move {
                let _ = self.faults.commit(prepared, key).await?;
                Err::<Decision, Failure>(Failure::Unknown)
            });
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

/// Today's appliers over `store` under `cost` (a process's GovState), for [`KEY`].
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

/// The key's group alone, its request budget daily: the correction lands on the key's own bucket
/// and the group's day bucket.
fn group_cost() -> Arc<CostBasis> {
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: 1_000_000,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

/// The legacy rate era usage is dated with now (the template's).
fn legacy_now() -> RawRateEra {
    RawRateEra::legacy(crate::rate_apply::effective_from_at(crate::store::now_ms()))
}

/// `widgets` whole widgets of [`LANE`] accrued now to `r`'s key in `era`, outside any admission.
fn accrue(r: &Rig, widgets: u64, now: u64, era: RawRateEra) {
    r.g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        None,
        &BTreeMap::from([("widgets".to_string(), Count::from(widgets))]),
        now,
        era,
    )
    .expect("accrued");
}

/// The tails the capture kept since its last take.
fn taken(capture: &seam::Capture) -> Vec<MoneyTail> {
    capture
        .take()
        .into_iter()
        .map(|built| built.tail.expect("the tail was built"))
        .collect()
}

/// One served request of `r`'s key (its admission's charge) with `widgets` whole widgets in `era`:
/// the money tails it leaves.
fn serve(r: &Rig, widgets: u64, now: u64, era: RawRateEra) -> Vec<MoneyTail> {
    let capture = seam::capture();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(r, widgets, now, era);
    let tails = taken(&capture);
    drop(capture);
    assert!(!tails.is_empty(), "the counts left in money tails");
    tails
}

/// [`serve`], its tails committed by the fresh node `node` of `r`'s Store.
async fn served_and_committed(r: &Rig, widgets: u64, now: u64, era: RawRateEra, node: u64) {
    let tails = serve(r, widgets, now, era);
    let mut writer = Node::fresh(&r.store, node).await;
    assert_eq!(writer.flush(&tails).await.unwrap(), Flushed::Applied);
}

/// The day's metering of [`KEY`] on [`LANE`]: one request, `widgets` whole widgets, priced in
/// `era` (an exact entry's metering version when it names one).
async fn metered(store: &CoreStore, now: u64, era: RawRateEra, widgets: i128) {
    store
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
            pricing_version: era
                .entry_id
                .map(|id| id.metering_version())
                .unwrap_or_default(),
            priced_from_ms: era.effective_from,
            usage_units: BTreeMap::from([("widgets".to_string(), widgets)]),
        })
        .await
        .expect("the day's metering");
}

/// The operator's -60 widgets.
fn minus_sixty() -> BTreeMap<String, Count> {
    BTreeMap::from([("widgets".to_string(), Count::from_micros(-60_000_000))])
}

/// The correction of [`KEY`]'s [`LANE`] usage arrived `now`, priced in `era`.
fn adjustment(delta: &BTreeMap<String, Count>, now: u64, era: RawRateEra) -> Adjustment<'_, Count> {
    Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: era.effective_from,
        entry_id: era.entry_id,
        rate_card_epoch_ms: now * 1_000,
        delta,
        now,
    }
}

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

/// Every target holds exactly `widgets` whole widgets.
async fn assert_widgets(store: &CoreStore, targets: &[(String, u64)], widgets: i128, what: &str) {
    for (bucket, window) in targets {
        assert_eq!(
            widgets_stored(store, bucket, *window).await,
            widgets,
            "{what}: {bucket}"
        );
    }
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

/// The whole widgets on [`LANE`] the in-memory cell of (bucket, window) holds, if it is loaded.
fn widgets_in_memory(g: &GovState, bucket: &str, window: u64) -> Option<i128> {
    let cells = g.budget.read(bucket);
    cells
        .get(bucket)
        .filter(|cell| cell.window_start == window)
        .map(|cell| {
            cell.lanes
                .iter()
                .filter(|lane| &*lane.lane == LANE)
                .map(|lane| lane.cur.get("widgets").map_or(0, |count| count.micros()))
                .sum::<i128>()
                / 1_000_000
        })
}

/// Every send of one correction is ONE attempt: the same id and the same body.
fn one_attempt(sends: &[String]) {
    assert!(!sends.is_empty(), "the correction was sent");
    assert!(
        sends.windows(2).all(|pair| pair[0] == pair[1]),
        "every resend keeps the exact id and body: {sends:?}"
    );
}

// ---- ledger_correction_cases.rs :222 ----

/// ledger_correction_cases:222. The key's 100 widgets are served under exact entry `first`; the
/// day's metering holds both `first` and its same-timestamp sibling `second`. The correction of
/// `first` (-60) is APPLIED and its reply lost: unresolved (`Err`, kept). Then the same action id
/// naming `second`: the source's "receipt for the first exact entry does not accept a second
/// entry's intent" is, on the cold path, the action's receipt (the first entry's intent digest)
/// REFUSING the other intent, nothing applied; the source's literal refusal (`Unplaced`: the
/// sibling owns none of the counts) is what the second entry's intent answers as an operation of
/// its own. The retry of the ORIGINAL intent under the action id (the cold path's resume) answers
/// AlreadyApplied. Every target ends CORRECTED (40): the first correction applied once. (The
/// corrections run on the admin verb's process, a GovState booted over the same Store and
/// hydrated, as the restarted process of ported_exactly_once's correction case.)
#[tokio::test]
async fn resumed_correction_does_not_treat_a_different_exact_entry_as_the_original_intent() {
    let (store, probe) = probe_store().await;
    let cost = group_cost();
    let now = crate::store::now();
    let first = RawRateEra::entry(0, EntryId([5; 12]));
    let second = RawRateEra::entry(0, EntryId([6; 12]));
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let targets = correction_targets(&cost, &r.key, "", now);
    assert!(!targets.is_empty(), "the correction's targets");
    served_and_committed(&r, 100, now, first, 101).await;
    metered(&store, now, first, 100).await;
    metered(&store, now, second, 100).await;
    assert_widgets(&store, &targets, 100, "served").await;

    let admin = rig_on(&store, cost.clone()).await;
    admin
        .g
        .hydrate_node_budgets(&admin.cost, 102, now)
        .await
        .expect("the boot hydrate");
    let delta = minus_sixty();
    probe.watch(ACTION);
    probe.lose_applied.store(true, Ordering::SeqCst);
    let lost = admin
        .g
        .adjust_usage_exact_action_async(&admin.cost, &adjustment(&delta, now, first), Some(ACTION))
        .await;
    probe.lose_applied.store(false, Ordering::SeqCst);
    assert!(
        lost.is_err(),
        "an applied correction whose reply is lost is never acknowledged: {lost:?}"
    );
    assert_widgets(
        &store,
        &targets,
        40,
        "the first entry's correction applied once",
    )
    .await;
    let first_sends = probe.sends();
    one_attempt(&first_sends);

    let other = admin
        .g
        .adjust_usage_exact_action_async(
            &admin.cost,
            &adjustment(&delta, now, second),
            Some(ACTION),
        )
        .await;
    assert!(
        matches!(&other, Err(error) if error.0 == OTHER_INTENT),
        "receipt for the first exact entry does not accept a second entry's intent: {other:?}"
    );
    let sibling = admin
        .g
        .adjust_usage_exact_action_async(
            &admin.cost,
            &adjustment(&delta, now, second),
            Some(OTHER_ACTION),
        )
        .await;
    assert!(
        matches!(sibling, Ok(Err(AdjustRefused::Unplaced { .. }))),
        "the second entry owns none of the counts: {sibling:?}"
    );
    let resumed = admin
        .g
        .adjust_usage_exact_action_async(&admin.cost, &adjustment(&delta, now, first), Some(ACTION))
        .await
        .expect("the correction reads");
    assert_eq!(resumed, Ok(()), "the original intent: already applied");
    assert_widgets(&store, &targets, 40, "CORRECTED, once").await;
    assert_eq!(
        probe.sends(),
        first_sends,
        "neither the other intent nor the resume sent the operation again"
    );
}

// ---- ledger_correction_cases.rs :406 ----

/// ledger_correction_cases:406. The key's 100 widgets committed; the -60 correction is APPLIED
/// and its reply lost: unresolved (`Err`), the Store CORRECTED (40). Concurrent usage (7) accrues.
/// Another error: the store goes down; the same correction is not acknowledged (unresolved, or
/// refused before any effect) and a hydrate over the outage fails rather than install anything
/// ("hydration cannot replace unresolved facts"). The store is back; the 7 is committed (the
/// source's flush) and the caller's retry under the same action id (the cold path's resume; the
/// source's background recovery is the removed flusher) is acknowledged: 40 + 7 = 47, the
/// correction once. Every send of the correction is ONE attempt (exact id and body, the source's
/// "every replay keeps exact id and body") and more than one was made (the re-drives of the lost
/// reply); the outage and the resume sent nothing more (the receipt answered). The source's
/// `usage_for_async` refusal while custody was unresolved tests the deleted custody.
#[tokio::test]
async fn unknown_correction_retains_exact_identity_through_another_error_and_background_recovery() {
    let (store, probe) = probe_store().await;
    let cost = group_cost();
    let now = crate::store::now();
    let era = legacy_now();
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let targets = correction_targets(&cost, &r.key, "", now);
    assert!(!targets.is_empty(), "the correction's targets");
    let mut writer = Node::fresh(&store, 101).await;
    let served = serve(&r, 100, now, era);
    assert_eq!(writer.flush(&served).await.unwrap(), Flushed::Applied);
    metered(&store, now, era, 100).await;
    assert_widgets(&store, &targets, 100, "served").await;

    let delta = minus_sixty();
    let correction = adjustment(&delta, now, era);
    probe.watch(ACTION);
    probe.lose_applied.store(true, Ordering::SeqCst);
    let lost =
        r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some(ACTION))
            .await;
    probe.lose_applied.store(false, Ordering::SeqCst);
    assert!(lost.is_err(), "unresolved, never acknowledged: {lost:?}");
    assert_widgets(&store, &targets, 40, "applied, its reply lost").await;
    let sends = probe.sends();
    assert!(sends.len() > 1, "the lost reply is re-driven: {sends:?}");
    one_attempt(&sends);

    let concurrent = serve(&r, 7, now, era);
    probe.down.store(true, Ordering::SeqCst);
    let refused =
        r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some(ACTION))
            .await;
    assert!(
        matches!(refused, Err(_) | Ok(Err(AdjustRefused::Preparation { .. }))),
        "another error: not acknowledged, nothing applied: {refused:?}"
    );
    assert!(
        r.g.hydrate_node_budgets(&r.cost, 104, now).await.is_err(),
        "hydration cannot replace the facts it cannot read"
    );
    probe.down.store(false, Ordering::SeqCst);
    assert_widgets(&store, &targets, 40, "the outage moved nothing").await;
    assert_eq!(writer.flush(&concurrent).await.unwrap(), Flushed::Applied);

    let resumed =
        r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some(ACTION))
            .await
            .expect("the correction reads");
    assert_eq!(resumed, Ok(()), "the retry under the action id: applied");
    assert_widgets(
        &store,
        &targets,
        40 + 7,
        "the correction once, the concurrent usage kept",
    )
    .await;
    assert_eq!(
        probe.sends(),
        sends,
        "the outage and the resume sent the operation no more"
    );
}

// ---- ledger_correction_cases.rs :456 ----

/// ledger_correction_cases:456. A correction sent from this process (the -60, APPLIED, its reply
/// lost: unresolved) is retried by the caller a day and a second later (`now` + 86 401: the
/// instant the correction is made, which its intent does not carry) under the same action id: it
/// is acknowledged (no "receipt retention expired" give-up, no LandedUnknown) and the Store holds
/// it ONCE (40). The source's "exactly one resend" with "the exact id and body" is, on the cold
/// path: every send of the operation is ONE attempt (the re-drives of the lost reply, identical),
/// and the day-old retry sends it no more (the receipt answers AlreadyApplied, which is what the
/// source's store replay answered). The recovery book, its selection and `backdate_recovery_send`
/// are the deleted custody.
#[tokio::test]
async fn a_day_old_correction_sent_here_resends_its_operation_and_applies_once() {
    let (store, probe) = probe_store().await;
    let cost = group_cost();
    let now = crate::store::now();
    let era = legacy_now();
    let r = rig_on(&store, cost.clone()).await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let targets = correction_targets(&cost, &r.key, "", now);
    assert!(!targets.is_empty(), "the correction's targets");
    served_and_committed(&r, 100, now, era, 101).await;
    metered(&store, now, era, 100).await;
    assert_widgets(&store, &targets, 100, "served").await;

    let delta = minus_sixty();
    probe.watch(ACTION);
    probe.lose_applied.store(true, Ordering::SeqCst);
    let lost =
        r.g.adjust_usage_exact_action_async(&r.cost, &adjustment(&delta, now, era), Some(ACTION))
            .await;
    probe.lose_applied.store(false, Ordering::SeqCst);
    assert!(lost.is_err(), "unresolved, never acknowledged: {lost:?}");
    assert_widgets(&store, &targets, 40, "applied, its reply lost").await;
    let sends = probe.sends();
    one_attempt(&sends);

    let day_later = Adjustment {
        now: now + 86_401,
        ..adjustment(&delta, now, era)
    };
    let resumed =
        r.g.adjust_usage_exact_action_async(&r.cost, &day_later, Some(ACTION))
            .await
            .expect("the correction reads");
    assert_eq!(resumed, Ok(()), "the day-old retry is acknowledged");
    assert_widgets(
        &store,
        &targets,
        40,
        "the resend replays the applied correction",
    )
    .await;
    assert_eq!(
        probe.sends(),
        sends,
        "the day-old retry sends the operation no more: its receipt answers"
    );
}

// ---- ledger_correction_cases.rs :1257 ----

/// ledger_correction_cases:1257. The first process admits a request (its charge: one request and
/// one fee on each charged bucket) with 100 widgets, committed by its writer (node 101). While the
/// -60 correction is in flight, the process accrues 7 more and refunds the request's fee (the
/// source's `before_add` hook); the correction is APPLIED and its reply lost (unresolved, ONE
/// attempt: the source's one correction call). The 7 and the refund leave in one money batch
/// whose acknowledgement is lost (the source's lost handoff ack), and the process dies. Another
/// writer (node 102) commits 13 foreign widgets of the same key (the source's FOREIGN_INPUT).
///
/// The restarted process (fresh node 103; the dead node 101 refused): the Store holds
/// 100 - 60 + 7 + 13 = 60 on every target and the boot hydrate loads 60 into memory (the source's
/// `hydrated` then `hydrated + CONCURRENT_INPUT`: on the cold path the common positive was
/// committed before the crash, so both readings are 60). The caller's retry of the correction
/// under the action id, twice (the source's two verdict resumes), is acknowledged, applies
/// nothing more, and leaves the Store and the hydrated memory at 60 ("posting common raw work
/// never installs the old whole before/accepted aggregates into hydrated RAM"); the fresh node's
/// passes resend nothing (the source's "lost checkpoint acknowledgement and restart reuse the same
/// authorized child": the dead batch is never resent and nothing posts twice). The fee: two
/// requests (the first and the foreign) and ONE fee (the first's refunded once, the foreign's
/// kept). RULED CHANGE: the source's `billable_requests == 1` held the first's fee negative in
/// quarantine pending the verdict; the cold path has no quarantine, so the refund posts once and
/// the remaining fee is the foreign request's. The checkpoint payload, the recovery states and the
/// quarantined capacity are the deleted custody.
#[tokio::test]
async fn checkpointed_common_positive_survives_lost_handoff_ack_and_posts_once_before_verdict() {
    let (store, probe) = probe_store().await;
    let cost = group_cost();
    let now = crate::store::now();
    let era = legacy_now();
    let first = rig_on(&store, cost.clone()).await;
    first
        .store
        .identity()
        .put_key(&first.key)
        .await
        .expect("the key");
    let targets = correction_targets(&cost, &first.key, "", now);
    assert!(!targets.is_empty(), "the correction's targets");
    let mut writer = Node::fresh(&store, 101).await;
    let capture = seam::capture();
    let grant = first
        .g
        .try_admit(&first.cost, &first.key, "", now)
        .expect("admitted");
    let charged: BTreeSet<(String, u64)> = buckets_of(grant.charge());
    assert!(!charged.is_empty(), "the admission's chain");
    accrue(&first, 100, now, era);
    grant.end_charge_in_tail();
    let served = taken(&capture);
    assert_eq!(writer.flush(&served).await.unwrap(), Flushed::Applied);
    metered(&store, now, era, 100).await;
    assert_widgets(&store, &targets, 100, "served").await;
    for (bucket, window) in &charged {
        assert_eq!(
            counted(&store, bucket, *window, &Counter::Requests).await,
            1,
            "{bucket}: the request"
        );
        assert_eq!(
            counted(&store, bucket, *window, &Counter::BillableRequests).await,
            1,
            "{bucket}: its fee"
        );
    }

    // In flight: the process accrues 7 more and refunds the request's fee.
    accrue(&first, 7, now, era);
    first.g.refund_charge(grant.charge());
    let concurrent = taken(&capture);
    drop(capture);
    assert!(!concurrent.is_empty(), "the concurrent money left in tails");
    let delta = minus_sixty();
    let correction = adjustment(&delta, now, era);
    probe.watch(ACTION);
    probe.lose_applied.store(true, Ordering::SeqCst);
    let lost = first
        .g
        .adjust_usage_exact_action_async(&first.cost, &correction, Some(ACTION))
        .await;
    probe.lose_applied.store(false, Ordering::SeqCst);
    assert!(lost.is_err(), "unresolved, never acknowledged: {lost:?}");
    let sends = probe.sends();
    one_attempt(&sends);
    assert_widgets(&store, &targets, 40, "the correction applied once").await;

    probe.faults.script([Reply::Lost]);
    assert_eq!(
        writer.flush(&concurrent).await.unwrap(),
        Flushed::Uncertain,
        "the concurrent batch landed, its acknowledgement lost"
    );
    assert_widgets(&store, &targets, 47, "the common positive landed once").await;
    drop(grant);
    drop(writer);
    drop(first);
    drop(store);

    // Another writer's usage of the same key.
    let store = restarted(&probe).await;
    let foreign = rig_on(&store, cost.clone()).await;
    let foreign_tails = serve(&foreign, 13, now, era);
    let mut other = Node::fresh(&store, 102).await;
    assert_eq!(other.flush(&foreign_tails).await.unwrap(), Flushed::Applied);
    drop(other);
    drop(foreign);

    // The restarted process.
    assert!(
        matches!(
            Node::open(&store, 101).await,
            Err(MoneyCommitError::NotFresh)
        ),
        "a restart never reopens the dead node"
    );
    let third = rig_on(&store, cost.clone()).await;
    third
        .g
        .hydrate_node_budgets(&third.cost, 103, now)
        .await
        .expect("the boot hydrate");
    let hydrated = 100 - 60 + 7 + 13;
    for (bucket, window) in &charged {
        assert_eq!(
            widgets_in_memory(&third.g, bucket, *window),
            Some(hydrated),
            "{bucket}: the hydrate loads the committed facts once"
        );
    }
    let mut fresh = Node::fresh(&store, 103).await;
    for pass in 0..2 {
        let resumed = third
            .g
            .adjust_usage_exact_action_async(&third.cost, &correction, Some(ACTION))
            .await
            .expect("the correction reads");
        assert_eq!(resumed, Ok(()), "pass {pass}: already applied");
        assert_eq!(fresh.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(
            fresh.chunks(),
            0,
            "pass {pass}: the restarted node resends nothing"
        );
        assert_widgets(
            &store,
            &targets,
            hydrated,
            &format!("pass {pass}: the correction, the common positive and the foreign usage once"),
        )
        .await;
        for (bucket, window) in &charged {
            assert_eq!(
                widgets_in_memory(&third.g, bucket, *window),
                Some(hydrated),
                "pass {pass}: {bucket}: the retry never moves the hydrated memory"
            );
            assert_eq!(
                counted(&store, bucket, *window, &Counter::Requests).await,
                2,
                "pass {pass}: {bucket}: the first and the foreign request"
            );
            assert_eq!(
                counted(&store, bucket, *window, &Counter::BillableRequests).await,
                1,
                "pass {pass}: {bucket}: the first's fee refunded once, the foreign's kept"
            );
        }
    }
    assert_eq!(
        probe.sends(),
        sends,
        "the correction is never sent again after the crash"
    );
}
