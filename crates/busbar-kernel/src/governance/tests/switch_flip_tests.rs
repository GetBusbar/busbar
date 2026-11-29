// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH, red first (MONEY-COLD-PATH-SWITCH "seven ways the flip loses or doubles money" and
//! the doctor's RT F3). Each test turns the cold path on for its own thread (`seam::capture`, the
//! kernel test's stand-in for the node's installed tail sink) and asserts what the flip must hold.
//! They prove the old flushes write no shared cell, a dirty cell alone fails no graceful stop, and
//! a cell is released once its tail committed.

use std::collections::BTreeMap;

use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::batch::seam;
use crate::governance::{BudgetCell, Count, GovState};

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

/// One widget counted on lane "m" of `id`'s all-time cell, marked changed now.
fn accrue(gov: &GovState, id: &str) {
    let mut cells = gov.budget.write(id);
    let cell = cells
        .entry(id.into())
        .or_insert_with(|| BudgetCell::fresh(0));
    cell.accrue_raw(
        "m",
        RawRateEra::legacy(0),
        &BTreeMap::from([("widgets".into(), Count::ONE)]),
    )
    .unwrap();
    cell.mark_dirty();
}

fn flushed_widgets(gov: &GovState, id: &str) -> Option<Count> {
    gov.budget
        .read(id)
        .get(id)
        .and_then(|cell| cell.lanes.first())
        .and_then(|lane| lane.flushed.get("widgets").copied())
}

/// WAYS 5 AND 6 (boot_app.rs:794-796 `let _ = flush_budgets/flush_metering`, and any old flush left
/// callable): after the switch the shared cells are never written. A write would sit beside the
/// node rows every reader sums: every count twice. FX-B8 deleted the old flushes (the arch gate's
/// UNW-13 and UNW-21 rows keep them gone); what is left to pin is that an accrual alone writes no
/// shared cell and acknowledges nothing.
#[tokio::test]
async fn after_the_switch_the_old_budget_flush_writes_no_shared_cell() {
    let gov = gov().await;
    let _cold = seam::capture();
    accrue(&gov, "vk_widgets");
    assert_eq!(
        flushed_widgets(&gov, "vk_widgets"),
        None,
        "no flight acknowledged the count: it was never sent to the shared cell"
    );
    let (plain, _dated) = gov
        .core_store()
        .expect("store")
        .ledger()
        .get_usage_pair("vk_widgets", "vk_widgets", 0)
        .await
        .expect("read");
    assert!(
        plain.requests == 0
            && plain.billable_requests == 0
            && plain.lanes.iter().all(|lane| lane.is_zero()),
        "the frozen shared cell holds nothing written after the switch"
    );
}

/// WAY 7 (dirty-cell gates): a dirty cell alone is not unsettled persistence after the switch,
/// or every graceful stop would exit 70: nothing writes the shared cells any more, so the flag
/// would never clear. The node's final batch answers for the money (root `shutdown::incomplete`).
#[tokio::test]
async fn after_the_switch_a_dirty_cell_alone_is_not_unsaved_spend() {
    let gov = gov().await;
    let _cold = seam::capture();
    accrue(&gov, "vk_widgets");
    assert!(!gov.has_unsettled_persistence());
    let custody = gov.spend_custody();
    assert!(!custody.spend_unsaved(), "{custody:?}");
}

/// RT F3: a cell whose change came after the money commit's watermark keeps its place through a
/// group delete and the release pass; once a commit after the change is marked, it is clean and
/// a group delete may let it go. Never dropped while its charge may still be in flight.
#[tokio::test]
async fn a_cell_changed_after_the_committed_watermark_survives_a_group_delete_until_its_tail_commits(
) {
    let gov = gov().await;
    let _cold = seam::capture();
    let id = "group:widgets@total";
    accrue(&gov, id);
    gov.budget
        .write(id)
        .get_mut(id)
        .expect("cell")
        .group_owners
        .insert("widgets".into());
    // No commit after the change yet: the release pass keeps it dirty, a group delete keeps it.
    gov.release_tailed_budgets();
    let kept = crate::off_path::governance::state::state_reclaim_group_cells(
        gov.budget.sweep_each(),
        "widgets",
        |_, _| false,
    );
    assert_eq!(
        kept, 0,
        "a cell whose tail may be in flight is never reclaimed"
    );
    assert!(gov.budget.read(id).get(id).is_some_and(|cell| cell.dirty));
    // A commit that took every tail handed after the change.
    seam::mark_committed(seam::generation().saturating_add(1));
    assert_eq!(gov.release_tailed_budgets(), 1);
    assert!(gov.budget.read(id).get(id).is_some_and(|cell| !cell.dirty));
    assert_eq!(
        flushed_widgets(&gov, id),
        Some(Count::ONE),
        "the committed count is acknowledged, nothing written"
    );
    let dropped = crate::off_path::governance::state::state_reclaim_group_cells(
        gov.budget.sweep_each(),
        "widgets",
        |_, _| false,
    );
    assert_eq!(dropped, 1);
}

/// DESIGNER SWA CONDITION 1: the usage-unread mark (ruling c: fee + zero, MARKED) rides the money
/// tail, is not money (a mark alone is still a tail; the cells are unchanged), survives the
/// encoding and is the first reason given.
#[test]
fn the_usage_unread_mark_rides_the_tail_and_survives_its_encoding() {
    use crate::governance::batch::{CellKey, Segment, TAIL_VERSION, TAIL_VERSION_UNREAD};
    let mut tail = crate::governance::batch::MoneyTail::new();
    tail.add_cell(
        CellKey {
            bucket: "vk_widgets".into(),
            window: 0,
            segment: Segment::Requests,
        },
        1,
    )
    .unwrap();
    let mut plain = Vec::new();
    tail.encode_into(&mut plain).unwrap();
    assert_eq!(
        plain[0], TAIL_VERSION,
        "an unmarked tail is byte-identical to before"
    );
    tail.mark_unread("unpriced").unwrap();
    tail.mark_unread("later").unwrap();
    assert_eq!(tail.unread(), Some("unpriced"), "the first mark wins");
    let mut marked = Vec::new();
    tail.encode_into(&mut marked).unwrap();
    assert_eq!(marked[0], TAIL_VERSION_UNREAD);
    let back = crate::governance::batch::MoneyTail::decode(&marked).unwrap();
    assert_eq!(back, tail);
    assert_eq!(back.unread(), Some("unpriced"));
    let mut alone = crate::governance::batch::MoneyTail::new();
    alone.mark_unread("unpriced").unwrap();
    assert!(
        !alone.is_empty(),
        "a mark is never dropped as an empty tail"
    );
}

/// DESIGNER 1 RULING F2: a request in flight when its key is deleted ends refused; its fee
/// refund and its request release apply EXACTLY ONCE against the key's cell, which the delete
/// kept (the cell retires by the entry rule, never by the delete).
#[tokio::test]
async fn a_request_in_flight_at_key_delete_that_ends_refused_gets_its_fee_refund_and_request_release_exactly_once(
) {
    let gov = std::sync::Arc::new(gov().await);
    let cold = seam::capture();
    gov.set_signing_key(Some(
        crate::governance::signing::TokenSigner::from_secret_bytes(
            &[3u8; 32],
            crate::governance::signing::DEFAULT_KID,
        ),
    ));
    let (key, _token) = gov
        .mint_signed_async(
            crate::governance::NewKeySpec {
                name: "in-flight".into(),
                ..Default::default()
            },
            4_000_000_000,
            1_700_000_000,
        )
        .await
        .unwrap();
    let cost = crate::cost::CostBasis::resolve_parts(None, 1, &BTreeMap::new());
    let grant = gov
        .try_admit(&cost, &key, "", 1_700_000_000)
        .expect("admitted");
    let admitted = cold.take();
    gov.delete_key_outcome_async(&key.id).await.unwrap();
    assert!(
        gov.budget.read(&key.id).get(key.id.as_str()).is_some(),
        "the delete kept the cell a request in flight still owns"
    );
    let _ = cold.take();
    assert!(
        admitted.is_empty(),
        "an admission builds no tail: {admitted:?}"
    );
    let counts = |gov: &GovState| {
        let map = gov.budget.read(&key.id);
        let cell = map.get(key.id.as_str()).expect("the kept cell");
        (cell.requests, cell.billable_requests)
    };
    assert_eq!(counts(&gov), (1, 1), "the in-flight charge, in memory");
    // ONE admission, ONE tail (designer 1A-SWITCH SW-NET BLOCKER; the drops that end an admission
    // outside a unit end open this scope): the give-backs and the admission's end (its charge,
    // reported by the grant's drop, once) ride one tail, never a refund and a release tail BEFORE
    // a charge tail (a commit between them would hold a give-back with no charge, or the reverse).
    {
        let _one = seam::grouped();
        gov.refund_charge(grant.charge());
        gov.release_request(grant.charge());
        assert!(
            cold.take().is_empty(),
            "nothing leaves before the admission's one tail closes"
        );
        assert_eq!(
            counts(&gov),
            (0, 0),
            "the refund and the release applied against the kept cell"
        );
        drop(grant);
    }
    let ended = cold.take();
    // Net over the unit's life, in its one tail: the request and the fee charged once (+1 each)
    // and given back once (-1 each) net to nothing, so nothing is handed. A give-back missing
    // leaves +1, a charge missing leaves -1: both would hand a tail.
    assert!(
        ended.is_empty(),
        "charged once, refunded once, released once, in ONE tail that nets to nothing: {ended:?}"
    );
    assert_eq!(counts(&gov), (0, 0), "nothing more applied");
}

/// UNW RULING (a), PORT of `host_measurement_bounded_revisions_are_atomic_and_cancellation_
/// retains_counts`: on the cold path a host measurement needs no custody; revisions stay atomic
/// and bounded; a cancelled (non-terminal) release carries nothing; the terminal carries the
/// counts in ONE tail (the request unit's) and a second terminal release carries nothing more.
#[tokio::test]
async fn ported_a_cold_host_measurement_keeps_revisions_atomic_and_its_terminal_carries_the_counts_in_one_tail(
) {
    use crate::host_measurement::{
        MeasurementBinding, MeasurementContext, MeasurementRuntime, Refusal,
    };
    let seal = crate::seal::acquire();
    let gov = std::sync::Arc::new(gov().await);
    let cold = seam::capture();
    let runtime = MeasurementRuntime::new(&seal, gov.clone(), 1).unwrap();
    let binding = || MeasurementBinding {
        caller: busbar_contract::services::Caller::issue(
            &seal,
            "stand-in".into(),
            busbar_contract::kinds::codes::KindCode::Hook,
        ),
        statement_digest: [3; 32],
        classes: vec!["work".into(), "items".into()],
    };
    let context = MeasurementContext::request(
        &seal,
        5,
        "vk_widgets".into(),
        String::new(),
        vec![crate::governance::selected::UnitTarget {
            bucket: "vk_widgets".into(),
            window: 0,
            group: None,
        }],
        99,
        RawRateEra::default(),
    )
    .unwrap();
    let op = runtime
        .reserve(&seal, binding(), &context, 7)
        .expect("no custody needed");
    assert!(matches!(
        runtime.reserve(&seal, binding(), &context, 7),
        Err(Refusal::Unavailable)
    ));
    op.capture(1, [(0, Count::ONE)]).unwrap();
    op.capture(1, [(0, Count::ONE)]).unwrap();
    assert_eq!(op.capture(1, [(0, Count::ZERO)]), Err(Refusal::Conflict));
    assert_eq!(
        op.capture(2, [(0, Count::from_micros(2_000_000)), (2, Count::ONE)]),
        Err(Refusal::Malformed)
    );
    // The source's revision (dev host_measurement/tests.rs:70): the NEXT revision the operation
    // accepts, history.len() + 1 (host_measurement.rs:434); one capture accepted, so 2. The
    // replay, the conflict and the malformed report add nothing (designer 1A ruling 2026-11-25
    // 04:05 (b) 2).
    assert_eq!(op.revision(), 2);
    op.released(false);
    assert!(
        cold.take().is_empty(),
        "a cancelled report carries nothing yet"
    );
    op.capture(2, [(0, Count::from_micros(2_000_000))]).unwrap();
    op.released(true);
    op.released(true);
    let built = cold.take();
    assert_eq!(built.len(), 1, "one tail for the terminal: {built:?}");
    let tail = built[0].tail.as_ref().expect("built");
    assert!(
        tail.cells()
            .any(|(cell, delta)| cell.bucket == "vk_widgets" && *delta == 2_000_000),
        "the terminal's counts ride the tail: {tail:?}"
    );
    assert_eq!(op.capture(3, [(0, Count::ONE)]), Err(Refusal::Conflict));
    assert_eq!(
        runtime.pending(),
        0,
        "carried by the tail, capacity is free"
    );
}

/// UNW RULING (a), PORT of `host_measurement_empty_terminal_frees_capacity_and_undeclared_
/// origin_is_refused`: an empty terminal frees capacity at once and a new invocation reserves
/// again; an undeclared origin is still refused at construction.
#[tokio::test]
async fn ported_a_cold_host_measurement_empty_terminal_frees_capacity_and_an_undeclared_origin_is_refused(
) {
    use crate::host_measurement::{
        MeasurementBinding, MeasurementContext, MeasurementRuntime, Refusal,
    };
    let seal = crate::seal::acquire();
    let gov = std::sync::Arc::new(gov().await);
    let cold = seam::capture();
    let runtime = MeasurementRuntime::new(&seal, gov.clone(), 1).unwrap();
    let binding = || MeasurementBinding {
        caller: busbar_contract::services::Caller::issue(
            &seal,
            "stand-in".into(),
            busbar_contract::kinds::codes::KindCode::Hook,
        ),
        statement_digest: [3; 32],
        classes: vec!["work".into(), "items".into()],
    };
    let context = MeasurementContext::system(&seal, 99, RawRateEra::default());
    let op = runtime.reserve(&seal, binding(), &context, 7).unwrap();
    op.released(true);
    assert_eq!(runtime.pending(), 0);
    assert!(cold.take().is_empty(), "an empty terminal carries nothing");
    let _next = runtime.reserve(&seal, binding(), &context, 7).unwrap();
    assert!(matches!(
        MeasurementContext::request(
            &seal,
            5,
            String::new(),
            String::new(),
            Vec::new(),
            99,
            RawRateEra::default(),
        ),
        Err(Refusal::Malformed)
    ));
}

/// Counters recorded on this thread, by `name{label=value,..}` (the money_tests recorder).
#[derive(Default)]
struct Counters(std::sync::Mutex<BTreeMap<String, std::sync::Arc<std::sync::atomic::AtomicU64>>>);
impl Counters {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(std::sync::atomic::Ordering::Relaxed))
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
        let cell = std::sync::Arc::clone(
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

/// The diagnostics emitted on this thread while `run` runs, as the fmt layer prints them.
fn diagnostics_of<T>(run: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let out = run();
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// A key minted on `gov` and one fee-charged admission on it (fee 1, no groups).
async fn admitted_key(
    gov: &GovState,
) -> (
    busbar_contract::records::VirtualKey,
    crate::cost::CostBasis,
    crate::governance::AdmitGrant,
) {
    gov.set_signing_key(Some(
        crate::governance::signing::TokenSigner::from_secret_bytes(
            &[3u8; 32],
            crate::governance::signing::DEFAULT_KID,
        ),
    ));
    let (key, _token) = gov
        .mint_signed_async(
            crate::governance::NewKeySpec {
                name: "live".into(),
                ..Default::default()
            },
            4_000_000_000,
            1_700_000_000,
        )
        .await
        .unwrap();
    let cost = crate::cost::CostBasis::resolve_parts(None, 1, &BTreeMap::new());
    let grant = gov
        .try_admit(&cost, &key, "", 1_700_000_000)
        .expect("admitted");
    (key, cost, grant)
}

/// THE TRIPWIRE (designer 1 ruling F2): once the cold path is on, a release that finds no cell
/// is coded and counted, never silent: BUSBAR-8034 once, site `release_without_cell`, and
/// `busbar_money_results_refused_total{site=release_without_cell}` counts 1.
#[tokio::test]
async fn a_release_that_finds_no_cell_logs_8034_once_and_counts_one() {
    let gov = gov().await;
    let _cold = seam::capture();
    let (key, _cost, grant) = admitted_key(&gov).await;
    gov.budget.write(&key.id).remove(key.id.as_str());
    let counters = Counters::default();
    let ((), logged) = diagnostics_of(|| {
        metrics::with_local_recorder(&counters, || gov.release_request(grant.charge()))
    });
    assert_eq!(
        counters.get("busbar_money_results_refused_total{site=release_without_cell}"),
        1
    );
    let banner = crate::diagnostics::MONEY_RESULT_REFUSED
        .banner()
        .to_string();
    assert_eq!(logged.matches(banner.as_str()).count(), 1, "{logged}");
    assert!(logged.contains("release_without_cell"), "{logged}");
}

/// PARALLEL REVIEW (fees net at end): an in-flight admission's charge is in no tail until it
/// ends, so neither a key delete, nor the sweep, nor a group cleanup may drop its cell while it
/// lives. The request then ends refused: its refund applies once against the kept cell, and the
/// cell goes only after the admission ended AND the money commit passed that end.
#[tokio::test]
async fn a_key_deleted_while_a_fee_charged_request_is_in_flight_keeps_its_cell_until_the_refund_and_its_commit(
) {
    use crate::governance::batch::Segment;
    let gov = gov().await;
    let cold = seam::capture();
    let (key, cost, grant) = admitted_key(&gov).await;
    let id = key.id.clone();
    // No commit has passed anything yet; the release pass may even clear `dirty`: the live
    // admission alone must hold the cell.
    seam::mark_committed(seam::generation().saturating_add(1));
    gov.release_tailed_budgets();
    gov.delete_key_outcome_async(&id).await.unwrap();
    let far = 1_700_000_000 + 400 * crate::governance::SECS_PER_DAY;
    for mut map in gov.budget.sweep_each() {
        crate::off_path::governance::state::state_sweep_budget_shard(&mut map, &cost, far);
    }
    crate::off_path::governance::state::state_reclaim_group_cells(
        gov.budget.sweep_each(),
        "any",
        |_, _| false,
    );
    assert!(
        gov.budget.read(&id).get(id.as_str()).is_some(),
        "a cell is never removed while an admission charged on it is live"
    );
    let _ = cold.take();
    gov.refund_charge(grant.charge());
    gov.release_request(grant.charge());
    let refunded: i128 = cold
        .take()
        .iter()
        .filter_map(|built| built.tail.as_ref().ok())
        .flat_map(|tail| tail.cells())
        .filter(|(cell, _)| cell.bucket == id && matches!(cell.segment, Segment::Fee { .. }))
        .map(|(_, delta)| *delta)
        .sum();
    assert_eq!(
        refunded, -1,
        "the refund applied once, against the kept cell"
    );
    drop(grant);
    // Ended, but no commit has passed its end yet: still kept.
    for mut map in gov.budget.sweep_each() {
        crate::off_path::governance::state::state_sweep_budget_shard(&mut map, &cost, far);
    }
    assert!(
        gov.budget.read(&id).get(id.as_str()).is_some(),
        "kept until the money commit passed the admission's end"
    );
    seam::mark_committed(seam::generation().saturating_add(1));
    gov.release_tailed_budgets();
    for mut map in gov.budget.sweep_each() {
        crate::off_path::governance::state::state_sweep_budget_shard(&mut map, &cost, far);
    }
    assert!(
        gov.budget.read(&id).get(id.as_str()).is_none(),
        "removed only after the end committed"
    );
}

/// THE CONDITION OF THE SWITCH (designer 1 point 6): A DIFFERENTIAL BILL. Over one request mix
/// (admissions; usage settled on two lanes; a refused request refunded and released; a delivered
/// one keeping its fee), the OLD bill (what the deleted budget flush wrote: each cell's
/// unacknowledged delta, `ExactUsageDelta::of`, the exact bytes its flight carried) equals the
/// COLD bill (the fold of every tail the seam built) for every cell: requests, the fee base and
/// every (lane, unit) count, summed over eras exactly as the old undated row summed them.
#[tokio::test]
async fn differential_the_cold_bill_equals_the_old_bill_for_every_cell_over_one_request_mix() {
    use crate::governance::batch::{fold, Segment};
    use crate::governance::exact_debt::ExactUsageDelta;
    let gov = gov().await;
    let cold = seam::capture();
    let (key, cost, first) = admitted_key(&gov).await;
    let at = 1_700_000_000;
    let mut grants = vec![first];
    for _ in 0..5 {
        grants.push(gov.try_admit(&cost, &key, "", at).expect("admitted"));
    }
    for (i, grant) in grants.iter().enumerate() {
        let units: BTreeMap<String, Count> = match i % 3 {
            0 => BTreeMap::from([("widgets".into(), Count::from_micros(1_500_000))]),
            1 => {
                // Refused: the fee comes back and the request is released.
                gov.refund_charge(grant.charge());
                gov.release_request(grant.charge());
                continue;
            }
            _ => BTreeMap::from([("gadgets".into(), Count::from_micros(1))]),
        };
        let lane = if i.is_multiple_of(2) { "m" } else { "n" };
        gov.record_counts_served_on(
            &cost,
            &key,
            grant.charge().chain(),
            "",
            lane,
            None,
            &units,
            at,
            grant.charge().raw_era(),
        )
        .expect("settled");
        // Delivered: its metered request (and class counts) on the lane, as the plane driver
        // meters a 2xx.
        gov.record_lane_counts_in_era(&key, lane, None, &units, at, grant.charge().raw_era())
            .expect("metered");
    }
    drop(grants);
    let built = cold.take();
    let tails: Vec<_> = built
        .iter()
        .map(|built| built.tail.clone().expect("every tail built"))
        .collect();
    let batch = fold(tails.iter()).expect("folds");
    // The old bill, per cell the mix touched.
    let cells = gov.budget.read(&key.id);
    let cell = cells.get(key.id.as_str()).expect("the key's cell");
    let old = ExactUsageDelta::of(cell, false);
    // The cold bill for the same bucket, summed as the old undated row sums.
    let (mut requests, mut fee) = (0i128, 0i128);
    let mut units: BTreeMap<(String, String), i128> = BTreeMap::new();
    for (cell_key, delta) in batch.cells() {
        if cell_key.bucket != key.id {
            continue;
        }
        match &cell_key.segment {
            Segment::Requests => requests += delta,
            Segment::Fee { .. } => fee += delta,
            Segment::Unit { lane, unit, .. } => {
                *units.entry((lane.clone(), unit.clone())).or_default() += delta;
            }
        }
    }
    assert_eq!(
        requests, old.requests,
        "requests: cold {requests}, old {}",
        old.requests
    );
    assert_eq!(
        fee, old.billable_requests,
        "fee base: cold {fee}, old {}",
        old.billable_requests
    );
    let old_units: BTreeMap<(String, String), i128> = old
        .lanes()
        .iter()
        .flat_map(|lane| {
            lane.usage_units
                .iter()
                .map(|(unit, micros)| ((lane.lane.clone(), unit.clone()), *micros))
        })
        .filter(|(_, micros)| *micros != 0)
        .collect();
    units.retain(|_, micros| *micros != 0);
    assert_eq!(
        units, old_units,
        "every (lane, unit) count is the old bill's"
    );
    assert!(
        batch.cells().all(|(cell_key, _)| cell_key.bucket == key.id),
        "the mix touched one bucket: nothing else billed"
    );
    drop(cells);
    // METERING, PER IDENTITY (never summed by class): the old bill is the pending metering map the
    // deleted metering flight wrote row by row; the cold bill is the batch's metering rows.
    // One identity's old bill: its pricing, its requests and its counts by class.
    type OldMeter = (
        Option<busbar_contract::records::MeteringPricingV1>,
        u64,
        BTreeMap<String, Count>,
    );
    let mut old_meters: BTreeMap<crate::governance::MeterIdentity, OldMeter> = BTreeMap::new();
    for shard in gov.pending_metering.shards.iter() {
        for (identity, counts) in shard.lock().unwrap().iter() {
            if !counts.is_zero() {
                old_meters.insert(
                    identity.clone(),
                    (
                        counts.pricing.clone(),
                        counts.requests,
                        counts.usage_units.clone(),
                    ),
                );
            }
        }
    }
    let cold_meters: BTreeMap<_, _> = batch
        .meters()
        .map(|(identity, delta)| {
            (
                identity.clone(),
                (
                    delta.pricing.clone(),
                    delta.requests,
                    delta.usage_units.clone(),
                ),
            )
        })
        .collect();
    assert!(!old_meters.is_empty(), "the mix metered something");
    assert_eq!(
        cold_meters, old_meters,
        "every metering row, per identity, is the old bill's"
    );
}

/// DESIGNER 1 POINT 1 (one-way): with NO flag on (no capture, no sink) nothing acknowledges the
/// count and a dirty cell is still not unsaved spend: there is no old path left to run (FX-B8
/// deleted the old flushes).
#[tokio::test]
async fn one_way_with_no_flag_the_old_flushes_write_nothing_and_a_dirty_cell_is_not_unsaved() {
    let gov = gov().await;
    accrue(&gov, "vk_widgets");
    assert_eq!(flushed_widgets(&gov, "vk_widgets"), None);
    assert!(!gov.has_unsettled_persistence());
    assert!(!gov.spend_custody().spend_unsaved());
}

/// The key's cell's request count and its acknowledged baseline, and whether it is dirty.
fn requests_of(gov: &GovState, id: &str) -> (u64, u64, bool) {
    let map = gov.budget.read(id);
    let cell = map.get(id).expect("the key's cell");
    (cell.requests, cell.flushed_requests, cell.dirty)
}

/// DESIGNER 1A-SWITCH CHANGE 2 (the pin of its ANSWER to MUST-CHECK (b)): the release pass may
/// acknowledge a cell while an admission charged on it is live (state.rs `release_tailed_budgets`
/// has no live check, by ruling): the committed watermark then covers a charge still in flight,
/// in no tail. Nothing is lost: the tail carries the charge BY VALUE, so the admission's end still
/// hands it whole, once (request +1, fee +1), and the live admission keeps the cell meanwhile.
#[tokio::test]
async fn the_release_pass_acknowledging_a_cell_under_a_live_admission_loses_nothing() {
    use crate::governance::batch::Segment;
    let gov = gov().await;
    let cold = seam::capture();
    let (key, _cost, grant) = admitted_key(&gov).await;
    let id = key.id.clone();
    assert!(cold.take().is_empty(), "an admission builds no tail");
    seam::mark_committed(seam::generation().saturating_add(1));
    gov.release_tailed_budgets();
    assert_eq!(
        requests_of(&gov, &id),
        (1, 1, false),
        "the release pass acknowledged the in-flight charge (the watermark covers it)"
    );
    drop(grant);
    let charged = cold.take();
    assert_eq!(
        charged.len(),
        1,
        "the admission's end: one tail: {charged:?}"
    );
    let sum = |fee: bool| -> i128 {
        charged
            .iter()
            .filter_map(|built| built.tail.as_ref().ok())
            .flat_map(|tail| tail.cells())
            .filter(|(cell, _)| cell.bucket == id)
            .filter(|(cell, _)| match &cell.segment {
                Segment::Requests => !fee,
                Segment::Fee { .. } => fee,
                Segment::Unit { .. } => false,
            })
            .map(|(_, delta)| *delta)
            .sum()
    };
    assert_eq!(sum(false), 1, "the request still billed, once: {charged:?}");
    assert_eq!(sum(true), 1, "the fee still billed, once: {charged:?}");
}

/// DESIGNER 1A-SWITCH ANSWER to MUST-CHECK (i), pinned: after the release pass acknowledged a
/// cell, a correction does NOT see an admission's charge still in flight as this node's unsaved
/// counts. That is right: a charge in no tail is not billed yet and must not be refundable; the
/// correction under-reads and `leans_on_memory` keeps a debit Store-covered. A plane admission's
/// charge is the one an in-memory correction could see (one `per_request` on the plane's fee
/// lane; `unsaved` reads unit lanes only): `unsaved` (off_path correction_cells.rs) bounds what it
/// counts per (lane, era, unit) by the cell's own debt `cur - flushed - own corrections`, which the
/// acknowledgement made 0 here, so it counts nothing of the charge. The charge itself is not
/// lost: the admission's end still hands it whole.
#[tokio::test]
async fn after_the_release_pass_a_correction_does_not_see_an_in_flight_plane_charge_as_unsaved() {
    use crate::governance::batch::Segment;
    use busbar_kernel_ledger::cost::PER_REQUEST;
    let gov = gov().await;
    let cold = seam::capture();
    let (key, cost, first) = admitted_key(&gov).await;
    drop(first);
    let id = key.id.clone();
    let grant = gov
        .try_admit(&cost, &key, "media\u{1f}", 1_700_000_000)
        .expect("admitted on the plane");
    let lane = grant
        .charge()
        .fee_lane()
        .expect("a plane admission charges its fee lane")
        .to_owned();
    let _ = cold.take();
    seam::mark_committed(seam::generation().saturating_add(1));
    gov.release_tailed_budgets();
    let (charged, debt) = {
        let map = gov.budget.read(&id);
        let cell = map.get(id.as_str()).expect("the key's cell");
        assert!(!cell.dirty, "the release pass acknowledged the cell");
        let micros = |counts: &BTreeMap<String, Count>| -> i128 {
            counts.get(PER_REQUEST).map_or(0, |count| count.micros())
        };
        cell.lanes.iter().filter(|row| *row.lane == *lane).fold(
            (0i128, 0i128),
            |(cur, debt), row| {
                (
                    cur + micros(&row.cur),
                    debt + micros(&row.cur) - micros(&row.flushed),
                )
            },
        )
    };
    assert_eq!(
        charged,
        Count::ONE.micros(),
        "the in-flight plane charge sits in memory on its fee lane"
    );
    assert_eq!(
        debt, 0,
        "unsaved's bound (cur - flushed) holds none of the in-flight charge: a correction does not see it"
    );
    drop(grant);
    let ended = cold.take();
    let carried: i128 = ended
        .iter()
        .filter_map(|built| built.tail.as_ref().ok())
        .flat_map(|tail| tail.cells())
        .filter(|(cell, _)| {
            cell.bucket == id
                && matches!(&cell.segment, Segment::Unit { lane: at, unit, .. } if *at == lane && unit == PER_REQUEST)
        })
        .map(|(_, delta)| *delta)
        .sum();
    assert_eq!(
        carried,
        Count::ONE.micros(),
        "the charge is not lost: its end hands it whole, once: {ended:?}"
    );
}
