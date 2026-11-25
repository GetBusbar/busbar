// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B6: the one awaited final flush. A simulated node holds pending in-memory money (B1 tails in
//! its outbox) over one real primitive Store; its flush is the cold-path batch as the plan states
//! it (fold the pulled tails, put the node's own rows, under its own head predicate, in ONE
//! candidate; what does not commit is carried). [`FinalFlush::run`] drives that flush once at stop.
//! Every assertion reads the Store (`read_bucket`), never the node's memory. Made-up units:
//! widgets and gadgets.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Mutation, Predicate, PreparedCandidate,
    CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use busbar_kernel_ledger::cost::RawRateEra;
use tokio::time::Instant;

use super::{Ended, FinalFlush, FlushPass};
use crate::governance::batch::{fold, CellKey, MoneyTail, Segment};
use crate::governance::drain::{EXIT_SPEND_SAVED_STREAMS_CUT, EXIT_SPEND_UNSAVED};
use crate::governance::{cohort_tag, BudgetEra};
use crate::off_path::governance::persistence::node_cells::{
    node_cell_puts, read_bucket, Counter, UsageCell,
};
use crate::persistence::commit::{NoEffectCause, SubmitResult};
use crate::persistence::facade::CoreStore;

const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 86_400 * 19_675;
const BUCKET: &str = "group:widgets@day";
const LANE: &str = "widget-lane";
/// The node's own head row (the watermark stand-in): written only by this node.
const HEAD: [u8; 16] = *b"test.b6.head.v1\0";
/// Bound on any wait in these tests, so a flush that never decides fails instead of hanging.
const PATIENCE: Duration = Duration::from_secs(60);

fn dated() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
}

/// One finished unit's money tail: one request, 1.5 widgets (undated), 0.000001 gadgets (dated).
fn unit_tail() -> MoneyTail {
    let mut tail = MoneyTail::new();
    let key = |segment| CellKey {
        bucket: BUCKET.into(),
        window: WINDOW,
        segment,
    };
    tail.add_cell(key(Segment::Requests), 1).unwrap();
    tail.add_cell(
        key(Segment::Unit {
            lane: LANE.into(),
            unit: "widgets".into(),
            era: None,
        }),
        1_500_000,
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

/// PN's adapter (ledger-M10-PN "Adapter for the joiner"): a batch cell as this node's usage cell.
fn cell_of(key: &CellKey) -> UsageCell {
    let (lane, counter, era) = match &key.segment {
        Segment::Requests => (String::new(), Counter::Requests, None),
        Segment::Fee { era } => (String::new(), Counter::BillableRequests, era.clone()),
        Segment::Unit { lane, unit, era } => {
            (lane.clone(), Counter::Unit(unit.clone()), era.clone())
        }
    };
    UsageCell {
        bucket: key.bucket.clone(),
        window: key.window,
        lane,
        counter,
        era: era.unwrap_or_default(),
    }
}

/// What the Store holds for the bucket, summed across nodes: (requests, widgets micros, gadgets
/// micros).
async fn stored(store: &CoreStore) -> (i128, i128, i128) {
    let sum = read_bucket(store, BUCKET, WINDOW)
        .await
        .expect("the store reads the bucket's node rows")
        .sum()
        .expect("the rows sum");
    let of = |counter: &Counter| -> i128 {
        sum.iter()
            .filter(|(cell, _)| cell.counter == *counter)
            .map(|(_, total)| *total)
            .sum()
    };
    (
        of(&Counter::Requests),
        of(&Counter::Unit("widgets".into())),
        of(&Counter::Unit("gadgets".into())),
    )
}

/// `n` units, each exactly once.
fn once(n: i128) -> (i128, i128, i128) {
    (n, n * 1_500_000, n)
}

/// A node with pending in-memory money and its one flush.
struct SimNode {
    store: Arc<CoreStore>,
    node: u64,
    /// Finished units' tails not yet pulled (the cores' outbox).
    outbox: Mutex<Vec<MoneyTail>>,
    /// Pulled by a flush that did not commit: driven again first.
    carried: Mutex<Vec<MoneyTail>>,
    /// The node's own committed totals and head, adopted only after an applied batch.
    totals: Mutex<BTreeMap<UsageCell, i128>>,
    head: Mutex<Option<Vec<u8>>>,
    /// The store refuses the batch before anything is sent.
    down: AtomicBool,
    passes: AtomicUsize,
}

impl SimNode {
    fn new(store: Arc<CoreStore>, node: u64) -> Self {
        Self {
            store,
            node,
            outbox: Mutex::new(Vec::new()),
            carried: Mutex::new(Vec::new()),
            totals: Mutex::new(BTreeMap::new()),
            head: Mutex::new(None),
            down: AtomicBool::new(false),
            passes: AtomicUsize::new(0),
        }
    }

    /// `n` units finished on the hot path: their tails go to the outbox, nothing to the store.
    fn serve(&self, n: usize) {
        let mut outbox = self.outbox.lock().unwrap();
        for _ in 0..n {
            outbox.push(unit_tail());
        }
    }

    fn head_address(&self) -> Address {
        Address {
            namespace: HEAD,
            key: self.node.to_be_bytes().to_vec(),
        }
    }

    fn carry(&self, tails: Vec<MoneyTail>) {
        let mut carried = self.carried.lock().unwrap();
        let newer = std::mem::replace(&mut *carried, tails);
        carried.extend(newer);
    }

    /// ONE FLUSH: pull (carried first), fold, and commit the node's own rows and head in one
    /// candidate under the head predicate. What does not commit is carried for the next pass.
    async fn flush(&self) -> FlushPass {
        self.passes.fetch_add(1, Ordering::SeqCst);
        let mut tails = std::mem::take(&mut *self.carried.lock().unwrap());
        tails.extend(std::mem::take(&mut *self.outbox.lock().unwrap()));
        if tails.is_empty() {
            return FlushPass::Applied;
        }
        if self.down.load(Ordering::SeqCst) {
            self.carry(tails);
            return FlushPass::Unavailable("the store refuses the batch".into());
        }
        let batch = fold(tails.iter()).expect("the tails fold");
        let deltas: Vec<(UsageCell, i128)> = batch
            .cells()
            .map(|(key, net)| (cell_of(key), net))
            .collect();
        let previous = self.totals.lock().unwrap().clone();
        let write = node_cell_puts(
            self.node,
            deltas.iter().map(|(cell, net)| (cell, *net)),
            &previous,
        )
        .expect("own-row puts");
        let head = self.head.lock().unwrap().clone();
        let next = head
            .as_deref()
            .map_or(0u64, |bytes| u64::from_be_bytes(bytes.try_into().unwrap()))
            .checked_add(1)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        let mut mutations = write.mutations;
        mutations.push(Mutation::Put {
            address: self.head_address(),
            value: Secret::new(next.clone()),
        });
        let id = match self.store.next_id() {
            Ok(id) => id,
            Err(error) => {
                self.carry(tails);
                return FlushPass::Unavailable(format!("the writer cannot stamp: {error:?}"));
            }
        };
        let prepared = PreparedCandidate::new(Candidate {
            id,
            codec: CANDIDATE_VERSION,
            predicates: vec![Predicate {
                address: self.head_address(),
                expected: head.map_or(ExpectedValue::Absent, |bytes| {
                    ExpectedValue::Exact(Secret::new(bytes))
                }),
            }],
            mutations,
            time: None,
            result: Secret::new(Vec::new()),
        })
        .expect("a valid candidate");
        match self.store.submit_traced(prepared).await {
            Ok((submission, cause)) => match submission.result {
                SubmitResult::Decided(decision) if matches!(*decision, Decision::Applied(_)) => {
                    self.totals.lock().unwrap().extend(write.totals);
                    *self.head.lock().unwrap() = Some(next);
                    FlushPass::Applied
                }
                SubmitResult::NoEffect(_) if cause == Some(NoEffectCause::Fenced) => {
                    self.carry(tails);
                    FlushPass::Fenced("the store fenced this writer".into())
                }
                other => {
                    self.carry(tails);
                    FlushPass::Unavailable(format!("not committed: {other:?}"))
                }
            },
            Err(error) => {
                self.carry(tails);
                FlushPass::Unavailable(format!("not admitted: {error:?}"))
            }
        }
    }

    fn passes(&self) -> usize {
        self.passes.load(Ordering::SeqCst)
    }
}

/// The final flush of `node`, its seal and retirement counted.
async fn stop(
    final_flush: &FinalFlush,
    node: &SimNode,
    sealed: &AtomicUsize,
    retired: &AtomicUsize,
    until: Instant,
) -> Ended {
    tokio::time::timeout(
        PATIENCE,
        final_flush.run(
            || {
                sealed.fetch_add(1, Ordering::SeqCst);
            },
            || node.flush(),
            || async {
                retired.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            until,
            Duration::from_millis(20),
        ),
    )
    .await
    .expect("the final flush decides")
}

#[tokio::test]
async fn a_final_flush_commits_every_pending_count_once_and_a_second_call_is_a_no_op() {
    let store = crate::real_store::core().await;
    let node = SimNode::new(Arc::clone(&store), 7);
    node.serve(5);
    assert_eq!(
        stored(&store).await,
        once(0),
        "nothing is stored before the stop"
    );

    let final_flush = FinalFlush::new();
    assert!(
        final_flush.admits_flush(),
        "a running node's ticks may flush"
    );
    let (sealed, retired) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let until = Instant::now() + Duration::from_secs(5);
    let ended = stop(&final_flush, &node, &sealed, &retired, until).await;
    assert_eq!(
        ended,
        Ended::Retired { passes: 1 },
        "one pass, applied, retired"
    );
    assert_eq!(ended.exit_code(), 0);
    assert_eq!(
        stored(&store).await,
        once(5),
        "the store holds every pending count exactly once (1.5 widgets and 0.000001 dated \
         gadgets per unit, exact)"
    );
    assert_eq!(node.passes(), 1, "ONE final batch");
    assert_eq!(
        (
            sealed.load(Ordering::SeqCst),
            retired.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert!(
        !final_flush.admits_flush(),
        "nothing may be flushed after the final flush"
    );

    // A second call drives nothing, seals and retires nothing more, and answers the same outcome.
    let again = stop(&final_flush, &node, &sealed, &retired, until).await;
    assert_eq!(
        again, ended,
        "the second call answers the first call's outcome"
    );
    assert_eq!(node.passes(), 1, "the second call is a no-op: no pass");
    assert_eq!(
        (
            sealed.load(Ordering::SeqCst),
            retired.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert_eq!(stored(&store).await, once(5), "nothing twice");
    assert_eq!(final_flush.ended(), Some(ended));
    assert_eq!(final_flush.exit_code(), 0);
}

#[tokio::test]
async fn two_concurrent_stops_drive_one_batch() {
    let store = crate::real_store::core().await;
    let node = SimNode::new(Arc::clone(&store), 7);
    node.serve(3);
    let final_flush = FinalFlush::new();
    let (sealed, retired) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let until = Instant::now() + Duration::from_secs(5);
    let (a, b) = tokio::join!(
        stop(&final_flush, &node, &sealed, &retired, until),
        stop(&final_flush, &node, &sealed, &retired, until),
    );
    assert_eq!(a, b, "both answer the one decided outcome");
    assert!(a.applied());
    assert_eq!(node.passes(), 1, "one batch, never two final flushes (B13)");
    assert_eq!(
        (
            sealed.load(Ordering::SeqCst),
            retired.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    assert_eq!(stored(&store).await, once(3));
}

#[tokio::test]
async fn a_store_down_then_up_within_the_bound_applies_the_carried_batch_once() {
    let store = crate::real_store::core().await;
    let node = Arc::new(SimNode::new(Arc::clone(&store), 7));
    node.serve(4);
    node.down.store(true, Ordering::SeqCst);
    let back = {
        let node = Arc::clone(&node);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            node.down.store(false, Ordering::SeqCst);
        })
    };
    let final_flush = FinalFlush::new();
    let (sealed, retired) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let until = Instant::now() + Duration::from_secs(10);
    let ended = stop(&final_flush, &node, &sealed, &retired, until).await;
    back.await.unwrap();
    assert!(
        ended.applied(),
        "the store came back inside the bound: {ended:?}"
    );
    assert_eq!(ended.exit_code(), 0);
    assert!(node.passes() >= 2, "the carried batch was driven again");
    assert_eq!(stored(&store).await, once(4), "the carried batch, once");
    assert_eq!(retired.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_store_down_past_the_bound_exits_unsaved_and_flushes_nothing_after() {
    let store = crate::real_store::core().await;
    let node = SimNode::new(Arc::clone(&store), 7);
    node.serve(4);
    node.down.store(true, Ordering::SeqCst);
    let final_flush = FinalFlush::new();
    let (sealed, retired) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let started = Instant::now();
    let until = started + Duration::from_millis(300);
    let ended = stop(&final_flush, &node, &sealed, &retired, until).await;
    assert!(
        matches!(ended, Ended::Unavailable { .. }),
        "undecided by the bound: {ended:?}"
    );
    assert_eq!(ended.exit_code(), EXIT_SPEND_UNSAVED, "70: spend not saved");
    assert!(Instant::now() >= until, "it waited out its bound");
    assert!(
        node.passes() >= 2,
        "it drove the batch again inside the bound"
    );
    assert_eq!(
        retired.load(Ordering::SeqCst),
        0,
        "no retirement without an applied batch"
    );
    assert_eq!(stored(&store).await, once(0), "nothing applied");

    // The store comes back after the process decided to exit: still nothing more is flushed.
    node.down.store(false, Ordering::SeqCst);
    let passes = node.passes();
    let again = stop(&final_flush, &node, &sealed, &retired, until).await;
    assert_eq!(again, ended);
    assert_eq!(
        node.passes(),
        passes,
        "a decided final flush never flushes again"
    );
    assert!(!final_flush.admits_flush());
    assert_eq!(stored(&store).await, once(0));
    assert_eq!(final_flush.exit_code(), EXIT_SPEND_UNSAVED);
}

#[tokio::test]
async fn a_fenced_writer_decides_at_once_and_exits_unsaved() {
    let backend = crate::real_store::native_backend().await;
    let first = crate::writer_takeover::started_over(Arc::clone(&backend)).await;
    let node = SimNode::new(Arc::clone(&first), 7);
    node.serve(2);
    let second = crate::writer_takeover::started_over(Arc::clone(&backend)).await;
    crate::writer_takeover::take_over(&second, first.authority().expect("the first writer"))
        .await
        .expect("the successor takes the writer over");

    let final_flush = FinalFlush::new();
    let (sealed, retired) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let until = Instant::now() + Duration::from_secs(30);
    let ended = stop(&final_flush, &node, &sealed, &retired, until).await;
    assert!(
        matches!(ended, Ended::Fenced { passes: 1, .. }),
        "a fenced batch is decided on its first pass, never retried to the bound: {ended:?}"
    );
    assert_eq!(
        ended.exit_code(),
        EXIT_SPEND_UNSAVED,
        "70: the batch never applied"
    );
    assert_eq!(
        retired.load(Ordering::SeqCst),
        0,
        "a fenced writer does not retire"
    );
    assert_eq!(
        stored(&second).await,
        once(0),
        "nothing of the fenced batch landed"
    );
}

#[tokio::test]
async fn an_applied_batch_whose_retirement_is_refused_exits_saved_not_retired() {
    let store = crate::real_store::core().await;
    let node = SimNode::new(Arc::clone(&store), 7);
    node.serve(2);
    let final_flush = FinalFlush::new();
    let until = Instant::now() + Duration::from_secs(5);
    let ended = tokio::time::timeout(
        PATIENCE,
        final_flush.run(
            || {},
            || node.flush(),
            || async { Err("the lease could not be released".to_string()) },
            until,
            Duration::from_millis(20),
        ),
    )
    .await
    .expect("the final flush decides");
    assert!(
        matches!(ended, Ended::NotRetired { passes: 1, .. }),
        "{ended:?}"
    );
    assert!(ended.applied());
    assert_eq!(
        ended.exit_code(),
        EXIT_SPEND_SAVED_STREAMS_CUT,
        "75: spend saved, writer not retired"
    );
    assert_eq!(stored(&store).await, once(2));
}

#[tokio::test]
async fn an_undecided_final_flush_answers_unsaved() {
    let final_flush = FinalFlush::new();
    assert_eq!(final_flush.ended(), None);
    assert_eq!(
        final_flush.exit_code(),
        EXIT_SPEND_UNSAVED,
        "a final flush the drain detached before it decided is spend not saved"
    );
}

#[tokio::test]
async fn a_first_run_dropped_mid_pass_lets_the_waiting_run_take_over_with_one_outcome() {
    let final_flush = FinalFlush::new();
    let until = Instant::now() + Duration::from_secs(5);
    let (passes, retired) = (AtomicUsize::new(0), AtomicUsize::new(0));

    // The first run's pass never returns.
    let mut first = Box::pin(final_flush.run(
        || {},
        || {
            passes.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<FlushPass>()
        },
        || async {
            retired.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        until,
        Duration::from_millis(20),
    ));
    assert!(
        futures::poll!(&mut first).is_pending(),
        "the pass is pending"
    );
    assert_eq!(passes.load(Ordering::SeqCst), 1);
    assert!(!final_flush.admits_flush(), "the first run sealed");

    // A second run waits for the first: it drives nothing while the first holds the run.
    let mut second = Box::pin(final_flush.run(
        || {},
        || {
            passes.fetch_add(1, Ordering::SeqCst);
            async { FlushPass::Applied }
        },
        || async {
            retired.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        until,
        Duration::from_millis(20),
    ));
    assert!(
        futures::poll!(&mut second).is_pending(),
        "the second run waits for the first"
    );
    assert_eq!(passes.load(Ordering::SeqCst), 1, "no second pass yet");
    assert_eq!(final_flush.ended(), None);

    // The drain detaches the first run mid-pass: the waiting run takes over and decides.
    drop(first);
    let answer = tokio::time::timeout(PATIENCE, second)
        .await
        .expect("the waiting run takes over and decides");
    assert_eq!(answer, Ended::Retired { passes: 1 });
    assert_eq!(
        passes.load(Ordering::SeqCst),
        2,
        "the taken-over run drove one pass"
    );
    assert_eq!(retired.load(Ordering::SeqCst), 1, "retired once");

    // Every answer agrees on the ONE recorded outcome.
    assert_eq!(final_flush.ended(), Some(answer.clone()));
    assert_eq!(final_flush.exit_code(), answer.exit_code());
    assert_eq!(final_flush.exit_code(), 0);
    let later = final_flush
        .run(
            || {},
            || async { FlushPass::Fenced("never driven".into()) },
            || async { Ok(()) },
            until,
            Duration::from_millis(20),
        )
        .await;
    assert_eq!(later, answer, "a later call answers the recorded outcome");
    assert_eq!(passes.load(Ordering::SeqCst), 2, "and drives nothing");
}
