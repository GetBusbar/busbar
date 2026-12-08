// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RUN-ONCE billing, the money side (row IX-D): the binding, the run tail addressed to the
//! binding's cells, the receipt (digest = run id, class, count only), the conflict judgement and
//! the settle hook. Kind-neutral: a made-up plane instance and made-up units (widgets, gadgets).
//! The exactly-once tests commit through the REAL candidate path over the in-tree memory Store.

use super::*;

use busbar_contract::persistence::{
    Candidate, Decision, Mutation, PersistenceBackend, PreparedCandidate, CANDIDATE_VERSION,
};
use busbar_kernel_ledger::cost::RawRateEra;

use crate::governance::{cohort_tag, BudgetEra};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::Limits;
use crate::real_store::memory_backend::MemoryBackend;

const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 86_400 * 19_675;
const TEAM: &str = "group:widgets@day";
const ORG: &str = "group:widget-org@month";
const ORG_WINDOW: u64 = 1_699_000_000;
const LANE: &str = "widget-plane/runs";
const MEMBER: &str = "key-widget-1";
const INSTANCE: &str = "widget-plane";
const REFERENCE: [u8; 16] = *b"run-of-widgets-1";

fn run() -> RunId {
    RunId::new(INSTANCE, REFERENCE).unwrap()
}

fn other_run() -> RunId {
    RunId::new(INSTANCE, *b"run-of-widgets-2").unwrap()
}

fn binding() -> RunBinding {
    RunBinding::new(vec![TEAM.into(), ORG.into()], LANE, MEMBER).unwrap()
}

fn era() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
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
        windows: [(TEAM.to_string(), WINDOW), (ORG.to_string(), ORG_WINDOW)]
            .into_iter()
            .collect(),
        era: era(),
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

fn usage(run: RunId, evidence: u8, widgets: i128, gadgets: i128) -> RunUsage {
    RunUsage {
        run,
        evidence: [evidence; 32],
        units: units(widgets, gadgets),
    }
}

fn stated(evidence: u8, widgets: i128, gadgets: i128, node: u64) -> RunTail {
    RunTail::stated(
        &binding(),
        &usage(run(), evidence, widgets, gadgets),
        &reading(),
        node,
    )
    .unwrap()
}

fn cell(bucket: &str, window: u64, unit: &str) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window,
        segment: Segment::Unit {
            lane: LANE.into(),
            unit: unit.into(),
            era: era(),
        },
    }
}

#[test]
fn a_run_tail_bills_every_bucket_of_the_binding_on_its_lane_in_the_statement_window() {
    let tail = stated(1, 3_000_000, 0, 7);
    let cells: Vec<(CellKey, i128)> = tail
        .tail()
        .cells()
        .map(|(key, n)| (key.clone(), *n))
        .collect();
    assert_eq!(
        cells,
        vec![
            (cell(ORG, ORG_WINDOW, "widgets"), 3_000_000),
            (cell(TEAM, WINDOW, "widgets"), 3_000_000),
        ],
        "every payer bucket, the binding's lane, the reading's window and cohort; zero classes left out"
    );
    let meters: Vec<_> = tail.tail().meters().collect();
    assert_eq!(meters.len(), 1, "one metering row");
    let (identity, delta) = meters[0];
    assert_eq!(
        identity.common,
        meter(),
        "the member's row at the stating node's card"
    );
    assert_eq!(identity.role, None);
    assert_eq!(
        delta.requests, 0,
        "the create counted the request; a run tail counts none"
    );
    assert_eq!(
        delta.usage_units,
        [("widgets".to_string(), Count::from_micros(3_000_000))]
            .into_iter()
            .collect()
    );
    assert_eq!(tail.receipt().mark, RunMark::Billed);
    assert_eq!(tail.receipt().evidence, [1; 32]);
    assert_eq!(tail.receipt().node, 7);
}

#[test]
fn the_receipt_digest_is_the_run_class_and_count_only() {
    let first = stated(1, 3_000_000, 2_000_000, 7);
    let again = stated(9, 3_000_000, 2_000_000, 8);
    assert_eq!(
        first.receipt().digest,
        again.receipt().digest,
        "another evidence digest and another node state the same final"
    );
    let mut other = reading();
    other.era = None;
    other.windows.insert(TEAM.into(), WINDOW + 86_400);
    let later = RunTail::stated(
        &binding(),
        &usage(run(), 1, 3_000_000, 2_000_000),
        &other,
        7,
    )
    .unwrap();
    assert_eq!(
        first.receipt().digest,
        later.receipt().digest,
        "the window and cohort of the statement are not in the digest"
    );
    assert_ne!(
        first.receipt().digest,
        stated(1, 3_000_001, 2_000_000, 7).receipt().digest
    );
    let elsewhere = RunTail::stated(
        &binding(),
        &usage(other_run(), 1, 3_000_000, 2_000_000),
        &reading(),
        7,
    )
    .unwrap();
    assert_ne!(first.receipt().digest, elsewhere.receipt().digest);
    assert_eq!(
        stated(1, 3_000_000, 0, 7).receipt().digest,
        receipt_digest(&run(), &units(3_000_000, 0)),
        "a zero class is not part of the digest"
    );
    assert_eq!(
        receipt_digest(&run(), &units(3_000_000, 0)),
        receipt_digest(
            &run(),
            &[("widgets".to_string(), Count::from_micros(3_000_000))]
                .into_iter()
                .collect()
        )
    );
}

#[test]
fn a_statement_cannot_name_another_payer_or_skip_a_payer_bucket() {
    let mut wrong_member = reading();
    let mut someone = meter();
    someone.0 = "key-someone-else".into();
    wrong_member.meter = someone;
    assert_eq!(
        RunTail::stated(&binding(), &usage(run(), 1, 1, 0), &wrong_member, 7),
        Err(RunError::Payer)
    );
    let mut wrong_lane = reading();
    let mut key = meter();
    key.2 = "gadget-plane/runs".into();
    wrong_lane.meter = key;
    assert_eq!(
        RunTail::stated(&binding(), &usage(run(), 1, 1, 0), &wrong_lane, 7),
        Err(RunError::Payer)
    );
    let mut missing = reading();
    missing.windows.remove(ORG);
    assert_eq!(
        RunTail::stated(&binding(), &usage(run(), 1, 1, 0), &missing, 7),
        Err(RunError::Window(ORG.into()))
    );
    assert_eq!(
        RunTail::stated(&binding(), &usage(run(), 1, -1, 0), &reading(), 7),
        Err(RunError::Units),
        "a negative final is refused, never billed"
    );
}

#[test]
fn a_final_of_zero_usage_and_an_unread_close_bill_nothing_and_still_write_a_receipt() {
    let zero = stated(1, 0, 0, 7);
    assert!(zero.tail().is_empty());
    assert_eq!(zero.receipt().mark, RunMark::Billed);
    let expired = RunTail::closed(run(), UnreadReason::Expired, [0; 32], 7);
    assert!(
        expired.tail().is_empty(),
        "the create fee is already billed"
    );
    assert_eq!(
        expired.receipt().mark,
        RunMark::Unread(UnreadReason::Expired)
    );
    let entry = RunEntry::Close(expired);
    let (predicate, address, value) = entry.row().unwrap();
    assert_eq!(address, receipt_address(&run()).unwrap());
    assert_eq!(predicate.address, address);
    assert!(matches!(predicate.expected, ExpectedValue::Absent));
    let seal = crate::seal::lend();
    assert_eq!(
        RunReceipt::decode(value.expose(&seal)).unwrap().mark,
        RunMark::Unread(UnreadReason::Expired)
    );
}

#[test]
fn the_binding_and_the_receipt_round_trip_strictly() {
    let bytes = binding().encode();
    assert_eq!(RunBinding::decode(&bytes), Ok(binding()));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(RunBinding::decode(&trailing), Err(RunError::Corrupt));
    assert_eq!(
        RunBinding::decode(&bytes[..bytes.len() - 1]),
        Err(RunError::Corrupt)
    );
    let receipt = *stated(1, 3_000_000, 0, 7).receipt();
    assert_eq!(RunReceipt::decode(&receipt.encode()), Ok(receipt));
    let mut bad = receipt.encode();
    bad[1] = 9;
    assert_eq!(RunReceipt::decode(&bad), Err(RunError::Corrupt));
    assert_eq!(
        RunBinding::new(vec![TEAM.into(), TEAM.into()], LANE, MEMBER),
        Err(RunError::Chain),
        "a chain names each bucket once"
    );
    assert_eq!(
        RunBinding::new(Vec::new(), LANE, MEMBER),
        Err(RunError::Chain)
    );
    assert_eq!(
        RunBinding::new(vec![TEAM.into()], LANE, ""),
        Err(RunError::Text)
    );
}

#[test]
fn the_binding_and_the_receipt_sit_side_by_side_keyed_by_the_run() {
    let binding_at = binding_address(&run()).unwrap();
    let receipt_at = receipt_address(&run()).unwrap();
    assert_eq!(binding_at.namespace, RUN_MONEY.0);
    assert_eq!(receipt_at.namespace, RUN_MONEY.0);
    assert_ne!(binding_at, receipt_at);
    assert_ne!(receipt_at, receipt_address(&other_run()).unwrap());
    let elsewhere = RunId::new("gadget-plane", REFERENCE).unwrap();
    assert_ne!(
        receipt_at,
        receipt_address(&elsewhere).unwrap(),
        "one reference under two instances is two runs"
    );
}

#[test]
fn a_stored_receipt_decides_every_later_statement_of_the_run() {
    let held = stated(1, 3_000_000, 2_000_000, 7).receipt().encode();
    let same = RunEntry::Close(stated(9, 3_000_000, 2_000_000, 8));
    assert_eq!(same.judge(None), Verdict::Fresh);
    assert_eq!(same.judge(Some(held.as_slice())), Verdict::AlreadyApplied);
    let other = RunEntry::Close(stated(1, 4_000_000, 2_000_000, 8));
    assert!(matches!(
        other.judge(Some(held.as_slice())),
        Verdict::Refused(RunConflict::Restated { .. })
    ));
    let expiry = RunEntry::Close(RunTail::closed(run(), UnreadReason::Expired, [0; 32], 8));
    assert_eq!(
        expiry.judge(Some(held.as_slice())),
        Verdict::AlreadyApplied,
        "a close after the final: the final stands"
    );
    let closed = RunTail::closed(run(), UnreadReason::Expired, [0; 32], 7)
        .receipt()
        .encode();
    assert_eq!(
        other.judge(Some(closed.as_slice())),
        Verdict::AlreadyApplied,
        "a final after the ceiling bills nothing"
    );
    assert_eq!(
        other.judge(Some(b"not a receipt".as_slice())),
        Verdict::Refused(RunConflict::Corrupt)
    );
    let bind = RunEntry::Bind {
        run: run(),
        binding: binding(),
    };
    assert_eq!(
        bind.judge(Some(binding().encode().as_slice())),
        Verdict::AlreadyApplied
    );
    let another = RunBinding::new(vec![TEAM.into()], LANE, "key-widget-2").unwrap();
    assert_eq!(
        bind.judge(Some(another.encode().as_slice())),
        Verdict::Refused(RunConflict::Rebound),
        "a duplicate create cannot bind twice"
    );
}

#[test]
fn the_book_holds_one_close_per_run_and_settles_each_receipt_once() {
    let mut book = RunBook::new();
    book.bind(other_run(), binding());
    book.close(stated(1, 3_000_000, 0, 7));
    book.close(stated(2, 3_000_000, 0, 7));
    book.close(stated(1, 5_000_000, 0, 7));
    assert_eq!(
        book.held().len(),
        2,
        "one binding, one close; the repeats are judged"
    );
    assert_eq!(book.stats().already_applied, 1);
    assert_eq!(book.stats().refused, 1);
    let taken = book.take();
    assert!(book.held().is_empty());
    let (predicates, puts) = run_rows(&taken).unwrap();
    assert_eq!(predicates.len(), 2);
    assert_eq!(puts.len(), 2);
    book.committed(taken);
    assert_eq!(book.stats().bound, 1);
    assert_eq!(book.stats().billed, 1);
    let mut settled = Vec::new();
    book.settle(|run, end, receipted| settled.push((run.clone(), end, receipted)));
    assert_eq!(
        settled,
        vec![
            (run(), RunEnd::AlreadyApplied, false),
            (
                run(),
                RunEnd::Refused(RunConflict::Restated {
                    held: receipt_digest(&run(), &units(3_000_000, 0)),
                    stated: receipt_digest(&run(), &units(5_000_000, 0)),
                }),
                false
            ),
            (other_run(), RunEnd::Bound, false),
            (run(), RunEnd::Billed, true),
        ],
        "core settles the work only once its receipt is committed"
    );
    let mut again = 0;
    book.settle(|_, _, _| again += 1);
    assert_eq!(again, 0, "each end is handed to the hook once");
}

#[test]
fn one_candidate_never_writes_a_run_row_twice() {
    let twice = vec![
        RunEntry::Close(stated(1, 3_000_000, 0, 7)),
        RunEntry::Close(stated(1, 3_000_000, 0, 7)),
    ];
    assert_eq!(run_rows(&twice).err(), Some(RunError::Duplicate));
}

/// One writer over a fresh memory Store, admitted as a node's boot leaves it.
async fn store() -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = Arc::new(MemoryBackend::default());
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

/// Commit the run rows of `entries` as one candidate: `true` applied, `false` a condition conflict.
async fn commit(store: &CoreStore, entries: &[RunEntry]) -> bool {
    let (predicates, puts) = run_rows(entries).unwrap();
    let prepared = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates,
        mutations: puts
            .into_iter()
            .map(|(address, value)| Mutation::Put { address, value })
            .collect(),
        time: None,
        result: Secret::new(Vec::new()),
    })
    .unwrap();
    let (submission, _) = store.submit_traced(prepared).await.unwrap();
    match submission.result {
        SubmitResult::Decided(decision) => match &*decision {
            Decision::Applied(_) => true,
            Decision::ConditionConflict => false,
            other => panic!("unexpected decision {other:?}"),
        },
        other => panic!("undecided {other:?}"),
    }
}

#[tokio::test]
async fn two_nodes_stating_one_run_bill_it_once_and_a_different_final_is_refused() {
    let store = store().await;
    assert!(
        commit(
            &store,
            &[RunEntry::Bind {
                run: run(),
                binding: binding()
            }]
        )
        .await
    );
    assert!(
        !commit(
            &store,
            &[RunEntry::Bind {
                run: run(),
                binding: binding()
            }]
        )
        .await,
        "a duplicate create cannot bind twice"
    );
    let first = vec![RunEntry::Close(stated(1, 3_000_000, 0, 7))];
    assert!(
        commit(&store, &first).await,
        "the first statement is receipted"
    );

    // Another node states the same final (and an unrelated run) after a lost reply.
    let mut book = RunBook::new();
    book.close(stated(2, 3_000_000, 0, 8));
    book.close(RunTail::closed(
        other_run(),
        UnreadReason::Unreadable,
        [3; 32],
        8,
    ));
    let entries = book.take();
    assert!(
        !commit(&store, &entries).await,
        "the stored receipt refuses the candidate"
    );
    let seen = read_runs(&store, &entries).await.unwrap();
    let fresh = book.judge(entries, &seen);
    assert_eq!(fresh.len(), 1, "only the unrelated run is sent again");
    assert_eq!(fresh[0].run(), &other_run());
    assert_eq!(book.stats().already_applied, 1);
    assert!(
        commit(&store, &fresh).await,
        "the rebuilt candidate applies"
    );
    book.committed(fresh);

    // A different final of the billed run: refused, nothing written.
    let restated = vec![RunEntry::Close(stated(1, 9_000_000, 0, 9))];
    assert!(!commit(&store, &restated).await);
    let seen = read_runs(&store, &restated).await.unwrap();
    assert!(book.judge(restated, &seen).is_empty());
    assert_eq!(book.stats().refused, 1);
    let held = read_runs(&store, &first).await.unwrap();
    assert_eq!(
        RunReceipt::decode(held[0].as_deref().unwrap())
            .unwrap()
            .digest,
        receipt_digest(&run(), &units(3_000_000, 0)),
        "the first receipt stands"
    );
}

#[test]
fn the_pricing_version_rides_the_metering_key_and_usage_without_one_is_refused() {
    let tail = stated(1, 3_000_000, 0, 7);
    let (identity, delta) = tail.tail().meters().next().unwrap();
    assert_eq!(
        identity.common.6, "widget-card-v3",
        "the row key keeps the pricing version"
    );
    assert_eq!(delta.pricing, None, "no selected-session evidence (rule a)");
    let mut unpriced = reading();
    unpriced.meter.6 = String::new();
    assert_eq!(
        RunTail::stated(&binding(), &usage(run(), 1, 1, 0), &unpriced, 7),
        Err(RunError::Unpriced)
    );
    assert!(
        RunTail::stated(&binding(), &usage(run(), 1, 0, 0), &unpriced, 7).is_ok(),
        "a final of zero usage moves no metering row and needs no price"
    );
}

#[test]
fn a_binding_answers_bound_only_once_it_is_committed() {
    let mut book = RunBook::new();
    book.bind(run(), binding());
    assert!(!book.bound(INSTANCE, &REFERENCE), "held is not committed");
    let in_flight = book.take();
    assert!(
        !book.bound(INSTANCE, &REFERENCE),
        "in flight (a lost ack included) is not committed"
    );
    book.restore(in_flight);
    let retried = book.take();
    let seen = vec![Some(binding().encode())];
    assert!(
        book.judge(retried, &seen).is_empty(),
        "the same binding read back after a lost ack"
    );
    assert!(
        book.bound(INSTANCE, &REFERENCE),
        "read back equal: committed"
    );
    assert!(!book.bound("gadget-plane", &REFERENCE));
    book.forget(&run());
    assert!(!book.bound(INSTANCE, &REFERENCE));

    let mut book = RunBook::new();
    book.bind(other_run(), binding());
    let taken = book.take();
    book.committed(taken);
    assert!(book.bound(INSTANCE, b"run-of-widgets-2"));
}

#[tokio::test]
async fn a_final_with_no_binding_is_refused_coded_and_never_billed() {
    let store = store().await;
    // Another node created `run()` and its binding committed; `other_run()` was never bound.
    assert!(
        commit(
            &store,
            &[RunEntry::Bind {
                run: run(),
                binding: binding()
            }]
        )
        .await
    );
    let mut book = RunBook::new();
    book.state(usage(other_run(), 1, 3_000_000, 0), reading());
    book.state(usage(run(), 1, 3_000_000, 0), reading());
    book.resolve(&store, 8).await.unwrap();
    assert_eq!(book.stated(), 0);
    assert_eq!(
        book.stats().unbound,
        1,
        "the unbound final is refused and counted"
    );
    assert_eq!(
        book.held().len(),
        1,
        "only the bound final rides the money batch"
    );
    assert_eq!(book.held()[0].run(), &run());
    let money = book.held()[0].money().unwrap();
    assert_eq!(
        money.cells().count(),
        2,
        "billed to the binding's two buckets, never to the stating caller"
    );
    let mut ends = Vec::new();
    book.settle(|run, end, receipted| ends.push((run.clone(), end, receipted)));
    assert_eq!(
        ends,
        vec![(other_run(), RunEnd::Refused(RunConflict::Unbound), false)]
    );
}

/// The log lines written while `f` runs (the coded reports).
#[derive(Clone, Default)]
struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// Review 1A point 1 (the run side of ONE CANDIDATE): a held entry boards the money candidate as
/// one `Absent` row with its run tail's money beside it, rides until its end is told, and only a
/// committed binding answers `bound`.
#[test]
fn a_boarded_run_entry_is_one_absent_row_with_its_money_and_is_bound_only_once_committed() {
    let mut book = RunBook::new();
    book.bind(other_run(), binding());
    book.close(stated(1, 3_000_000, 0, 7));
    let boarded = book.board();
    assert_eq!(
        boarded.len(),
        2,
        "every held entry rides the next money candidate"
    );
    assert!(book.held().is_empty());
    assert_eq!(book.riding(), 2);
    assert_ne!(boarded[0].id, boarded[1].id);
    assert!(boarded.iter().all(|b| b.id >= RUN_RIDER_IDS));
    assert_eq!(boarded[0].address, binding_address(&other_run()).unwrap());
    assert!(boarded[0].money.is_none(), "a binding moves no money");
    assert_eq!(boarded[1].address, receipt_address(&run()).unwrap());
    assert_eq!(
        boarded[1].money.as_ref().map(|money| money.cells().count()),
        Some(2),
        "the run tail's deltas ride with its receipt"
    );
    let seal = crate::seal::lend();
    assert_eq!(
        RunReceipt::decode(boarded[1].value.expose(&seal)).unwrap(),
        *stated(1, 3_000_000, 0, 7).receipt()
    );
    assert!(
        !book.bound(INSTANCE, b"run-of-widgets-2"),
        "riding is not committed"
    );
    book.rode(boarded[0].id, Rode::Committed);
    book.rode(boarded[1].id, Rode::Committed);
    assert!(book.bound(INSTANCE, b"run-of-widgets-2"));
    assert_eq!(book.riding(), 0);
    book.rode(boarded[1].id, Rode::Committed);
    assert_eq!(
        (book.stats().bound, book.stats().billed),
        (1, 1),
        "an end told twice counts once"
    );
    let mut ends = Vec::new();
    book.settle(|run, end, receipted| ends.push((run.clone(), end, receipted)));
    assert_eq!(
        ends,
        vec![
            (other_run(), RunEnd::Bound, false),
            (run(), RunEnd::Billed, true)
        ]
    );
}

/// Review 1A point 2 (THE LOSER DOES NOT POISON THE BATCH): a rider that lost its `Absent` leaves
/// with what was read and is judged alone (same final: already applied; another final: refused);
/// the rest of the batch commits; a rider refused alone ends refused and never answers `bound`.
#[test]
fn a_conflicted_run_rider_leaves_the_batch_judged_and_the_rest_commits() {
    let stored = stated(1, 3_000_000, 0, 7).receipt().encode();
    let mut book = RunBook::new();
    book.close(stated(2, 3_000_000, 0, 8));
    book.close(RunTail::closed(
        other_run(),
        UnreadReason::Unreadable,
        [3; 32],
        8,
    ));
    let boarded = book.board();
    assert_eq!(boarded.len(), 2);
    book.rode(boarded[0].id, Rode::Conflicted(vec![Some(stored.clone())]));
    book.rode(boarded[1].id, Rode::Committed);
    assert_eq!(
        book.stats().already_applied,
        1,
        "the loser is dropped, counted"
    );
    assert_eq!(book.stats().closed, 1, "the rest of the batch commits");
    assert!(book.held().is_empty(), "the loser never rides again");
    book.close(stated(1, 9_000_000, 0, 9));
    let again = book.board();
    assert_eq!(again.len(), 1);
    book.rode(again[0].id, Rode::Conflicted(vec![Some(stored)]));
    assert_eq!(book.stats().refused, 1, "another final is refused");
    book.bind(run(), binding());
    let lone = book.board();
    assert_eq!(lone.len(), 1);
    book.rode(lone[0].id, Rode::Refused("TooLarge".into()));
    assert!(!book.bound(INSTANCE, &REFERENCE));
    assert_eq!(book.riding(), 0);
    let mut ends = Vec::new();
    book.settle(|run, end, receipted| ends.push((run.clone(), end, receipted)));
    assert_eq!(
        ends,
        vec![
            (run(), RunEnd::AlreadyApplied, true),
            (other_run(), RunEnd::Closed(UnreadReason::Unreadable), true),
            (
                run(),
                RunEnd::Refused(RunConflict::Restated {
                    held: receipt_digest(&run(), &units(3_000_000, 0)),
                    stated: receipt_digest(&run(), &units(9_000_000, 0)),
                }),
                true
            ),
            (run(), RunEnd::Refused(RunConflict::Unwritable), false),
        ]
    );
}

/// One candidate never names a row twice (a second Put on one address makes the whole candidate
/// invalid: the money writer would stop): a close of a run already RIDING is judged against the
/// riding one, never boarded beside it; a rider that read its row absent rides again.
#[test]
fn a_second_close_of_a_riding_run_never_boards_beside_it() {
    let mut book = RunBook::new();
    book.close(stated(1, 3_000_000, 0, 7));
    let first = book.board();
    assert_eq!(first.len(), 1);
    book.close(stated(2, 3_000_000, 0, 7));
    book.close(stated(1, 4_000_000, 0, 7));
    assert!(
        book.board().is_empty(),
        "no second receipt row of a riding run"
    );
    assert_eq!(book.stats().already_applied, 1);
    assert_eq!(book.stats().refused, 1);
    book.rode(first[0].id, Rode::Conflicted(vec![None]));
    assert_eq!(book.held().len(), 1, "read absent: held again");
    assert_eq!(book.board().len(), 1, "and it rides the next candidate");
}

/// Review 1A point 10: every refusal of a run entry is coded BUSBAR-8035 (run-receipt-refused)
/// once, naming the run, including a restated final or a second binding met in the book itself.
#[test]
fn every_refused_run_entry_is_coded_once() {
    let (stats, logs) = logged(|| {
        let mut book = RunBook::new();
        book.close(stated(1, 3_000_000, 0, 7));
        book.close(stated(1, 4_000_000, 0, 7));
        book.bind(run(), binding());
        book.bind(
            run(),
            RunBinding::new(vec![TEAM.into()], LANE, "key-widget-2").unwrap(),
        );
        book.stats()
    });
    assert_eq!(stats.refused, 2);
    let coded: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains(RUN_RECEIPT_REFUSED_BANNER))
        .collect();
    assert_eq!(coded.len(), 2, "one coded line per refusal: {logs}");
    assert!(coded.iter().all(|line| line.contains(&run().to_string())));
}

const RUN_RECEIPT_REFUSED_BANNER: &str = "BUSBAR-8035";

// ---- IX-J shift 3b: the designer's 15:26 review of IX-D (CHANGE 2, 4) and 15:30 of IX-C (2, 6) ----

/// IX-D REVIEW 15:26 CHANGE 2 (a lost bill must be correctable): a close the money candidate
/// refused ALONE is a bill lost for a run already served. It has its own counter (never
/// `refused`), and its one coded line carries the cells, the deltas and the pricing version.
#[test]
fn a_run_row_refused_alone_is_counted_unwritable_and_its_line_carries_the_bill() {
    let (stats, logs) = logged(|| {
        let mut book = RunBook::new();
        book.close(stated(1, 3_000_000, 0, 7));
        let boarded = book.board();
        book.rode(boarded[0].id, Rode::Refused("TooLarge".into()));
        book.stats()
    });
    assert_eq!(
        (stats.unwritable, stats.refused),
        (1, 0),
        "a lost bill has its own counter"
    );
    let coded: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains(RUN_RECEIPT_REFUSED_BANNER))
        .collect();
    assert_eq!(coded.len(), 1, "one coded line: {logs}");
    for wanted in [
        run().to_string(),
        TEAM.to_string(),
        ORG.to_string(),
        "3000000".to_string(),
        "widget-card-v3".to_string(),
        "TooLarge".to_string(),
    ] {
        assert!(
            coded[0].contains(&wanted),
            "the line names {wanted}: {}",
            coded[0]
        );
    }
}

/// IX-D REVIEW 15:26 CHANGE 4 (bound): the book holds at most MAX_BOOK_RUNS entries. Past it a
/// request's final (and a create's binding) is refused and counted: NOT billed, NOT settled (the
/// next GET or poll states it again), never dropped silently.
#[test]
fn a_full_book_refuses_a_final_and_a_binding_counted_and_never_billed() {
    let mut book = RunBook::new();
    for n in 0..MAX_BOOK_RUNS {
        let mut reference = [0u8; 16];
        reference[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
        let id = RunId::new(INSTANCE, reference).unwrap();
        assert!(book.state(usage(id, 1, 3_000_000, 0), reading()));
    }
    assert!(
        !book.state(usage(run(), 1, 3_000_000, 0), reading()),
        "full: the final is refused"
    );
    assert!(!book.bind(run(), binding()), "full: the binding is refused");
    assert_eq!(book.stats().full, 2);
    assert_eq!(book.stated(), MAX_BOOK_RUNS);
    assert!(book.held().is_empty());
    let mut ends = Vec::new();
    book.settle(|run, end, receipted| ends.push((run.clone(), end, receipted)));
    assert!(ends.is_empty(), "neither billed nor settled");
}

/// IX-D REVIEW 15:26 CHANGE 4 (bound): the bound set holds the runs still open; a run whose
/// receipt committed leaves it (its later finals read the binding row and meet the receipt).
#[test]
fn a_receipted_run_leaves_the_bound_set() {
    let mut book = RunBook::new();
    book.bind(run(), binding());
    let bind = book.board();
    book.rode(bind[0].id, Rode::Committed);
    assert!(book.bound(INSTANCE, &REFERENCE));
    book.close(stated(1, 3_000_000, 0, 7));
    let close = book.board();
    book.rode(close[0].id, Rode::Committed);
    assert!(
        !book.bound(INSTANCE, &REFERENCE),
        "a receipted run is no longer held as bound"
    );
    assert!(book.bound_runs().is_empty());
}

/// IX-C REVIEW 15:30 CHANGE 2 (orphan binding): the binding carries the run's ceiling, and the
/// money writer closes a committed binding past its ceiling and the margin ONCE, unread (reason
/// expired): one receipt, nothing billed; the binding leaves the book.
#[test]
fn an_unwritten_binding_is_closed_once_at_its_ceiling_and_bills_nothing() {
    use crate::host_work::RUN_CLOSE_MARGIN_MS;
    const CEILING: u64 = 1_060_000;
    assert_eq!(
        RunBinding::decode(&binding().until(CEILING).encode()).map(|b| b.ceiling_ms()),
        Ok(CEILING),
        "the binding row carries the ceiling"
    );
    let mut book = RunBook::new();
    book.bind(run(), binding().until(CEILING));
    let bind = book.board();
    book.rode(bind[0].id, Rode::Committed);
    assert_eq!(
        book.expire_bound(CEILING + RUN_CLOSE_MARGIN_MS - 1, 7),
        0,
        "not before the ceiling and the margin"
    );
    assert_eq!(book.expire_bound(CEILING + RUN_CLOSE_MARGIN_MS, 7), 1);
    assert_eq!(
        book.expire_bound(CEILING + RUN_CLOSE_MARGIN_MS, 7),
        0,
        "once while its close is pending"
    );
    let close = book.board();
    assert_eq!(close.len(), 1);
    assert_eq!(close[0].address, receipt_address(&run()).unwrap());
    assert!(
        close[0].money.as_ref().is_some_and(MoneyTail::is_empty),
        "bills nothing"
    );
    let seal = crate::seal::lend();
    assert_eq!(
        RunReceipt::decode(close[0].value.expose(&seal))
            .unwrap()
            .mark,
        RunMark::Unread(UnreadReason::Expired)
    );
    book.rode(close[0].id, Rode::Committed);
    assert_eq!(book.stats().closed, 1);
    assert!(
        !book.bound(INSTANCE, &REFERENCE),
        "the orphan binding leaves the book"
    );
    assert_eq!(book.expire_bound(u64::MAX, 7), 0, "closed once");
    let mut ends = Vec::new();
    book.settle(|run, end, receipted| ends.push((run.clone(), end, receipted)));
    assert_eq!(
        ends,
        vec![
            (run(), RunEnd::Bound, false),
            (run(), RunEnd::Closed(UnreadReason::Expired), true),
        ]
    );
}

/// IX-C REVIEW 15:30 CHANGE 6: a final that meets the run's EXPIRED receipt (read back after a
/// conflict, or met in the book itself while the expiry close rides) is already applied and bills
/// nothing, and it has its own counter and a coded line with its bill: visible, correctable.
#[test]
fn a_final_after_an_expired_receipt_is_counted_late_and_coded_with_its_bill() {
    let expired = RunTail::closed(run(), UnreadReason::Expired, [0; 32], 7)
        .receipt()
        .encode();
    let (stats, logs) = logged(move || {
        let mut book = RunBook::new();
        book.close(stated(1, 3_000_000, 0, 8));
        let boarded = book.board();
        book.rode(boarded[0].id, Rode::Conflicted(vec![Some(expired)]));
        book.close(RunTail::closed(
            other_run(),
            UnreadReason::Expired,
            [0; 32],
            7,
        ));
        let riding = book.board();
        assert_eq!(riding.len(), 1);
        book.close(
            RunTail::stated(
                &binding(),
                &usage(other_run(), 2, 5_000_000, 0),
                &reading(),
                8,
            )
            .unwrap(),
        );
        book.stats()
    });
    assert_eq!(
        (stats.already_applied, stats.late, stats.billed),
        (2, 2, 0),
        "already applied, counted late, nothing billed"
    );
    let coded: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains(RUN_RECEIPT_REFUSED_BANNER))
        .collect();
    assert_eq!(coded.len(), 2, "one coded line per late final: {logs}");
    assert!(coded[0].contains(&run().to_string()) && coded[0].contains("3000000"));
    assert!(coded[1].contains(&other_run().to_string()) && coded[1].contains("5000000"));
}

/// FORMATS (VERSIONS-ARE-155-PLUS-ONE): run money rows are born in 1.6.0, so the binding (and the
/// receipt) this build writes is version 1, the only version read: a binding naming any other
/// version is refused as corrupt.
#[test]
fn the_binding_and_the_receipt_are_version_one() {
    let bytes = binding().encode();
    assert_eq!(bytes[0], 1, "the binding is version 1");
    let receipt = *stated(1, 3_000_000, 0, 7).receipt();
    assert_eq!(receipt.encode()[0], 1, "the receipt is version 1");
    for other in [0u8, 2, 3] {
        let mut moved = bytes.clone();
        moved[0] = other;
        assert_eq!(
            RunBinding::decode(&moved),
            Err(RunError::Corrupt),
            "{other}"
        );
    }
}

fn chain_of(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("group:bucket-{i}@day")).collect()
}

/// A payer chain names at most 64 buckets: 64 is admitted (and round-trips), 65 is refused as a chain.
#[test]
fn max_run_chain_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_RUN_CHAIN, 64);
    let at = RunBinding::new(chain_of(64), LANE, MEMBER).expect("64 buckets are admitted");
    assert_eq!(RunBinding::decode(&at.encode()), Ok(at));
    assert_eq!(
        RunBinding::new(chain_of(65), LANE, MEMBER),
        Err(RunError::Chain)
    );
}

fn run_numbered(n: usize) -> RunId {
    let mut reference = [0u8; 16];
    reference[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
    RunId::new(INSTANCE, reference).unwrap()
}

/// One money candidate boards at most 256 run entries, oldest first: 256 held board together, a 257th waits
/// for the next candidate.
#[test]
fn max_runs_per_candidate_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_RUNS_PER_CANDIDATE, 256);
    let mut book = RunBook::new();
    for n in 0..256 {
        assert!(book.bind(run_numbered(n), binding()));
    }
    assert_eq!(book.board().len(), 256);
    assert!(
        book.board().is_empty(),
        "nothing is left for a next candidate"
    );

    let mut book = RunBook::new();
    for n in 0..257 {
        assert!(book.bind(run_numbered(n), binding()));
    }
    assert_eq!(
        book.board().len(),
        256,
        "the 257th does not ride this candidate"
    );
    assert_eq!(book.board().len(), 1, "it rides the next one");
}

/// A run receipt is exactly 75 bytes (version, mark, reason, digest 32, evidence 32, node 8): 75 decodes,
/// 74 and 76 are refused as corrupt.
#[test]
fn receipt_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(RECEIPT_BYTES, 1 + 1 + 1 + 32 + 32 + 8);
    assert_eq!(RECEIPT_BYTES, 75);
    let receipt = *stated(1, 3_000_000, 0, 7).receipt();
    let bytes = receipt.encode();
    assert_eq!(bytes.len(), 75);
    assert_eq!(RunReceipt::decode(&bytes), Ok(receipt));
    assert_eq!(RunReceipt::decode(&bytes[..74]), Err(RunError::Corrupt));
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(RunReceipt::decode(&longer), Err(RunError::Corrupt));
}
