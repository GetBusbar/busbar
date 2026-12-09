// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.9: the durable push queue, on core's in-tree store.

use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::{BoxFut, CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::plane::tag as plane;
use busbar_plugin_sdk::plane::PUSH_DELIVERED;
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::types::KindCode;

use super::outcome::Finished;
use super::{ConnectorPushSink, Dropped, Round, StorePushQueue, MAX_PUSH};
use crate::plane_driver::port_fetch::{PlaneFetch, PlaneFetchReply, PlaneFetchRequest};
use crate::plugin_records::RecordsDenied;
use crate::retry::{PortError, Retry, RetryPolicy, RetrySite};

#[path = "store_clock_tests.rs"]
mod store_clock;

const START: u64 = 1_800_000_000;

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(START) };
}

/// The queue's clock answers UNIX milliseconds; these tests step it in whole seconds.
fn clock() -> u64 {
    NOW.with(Cell::get) * 1000
}

fn advance(s: u64) {
    NOW.with(|cell| cell.set(cell.get() + s));
}

pub(super) fn caller<'a>(plugin: &'a str, name: &'a str, instance: u64) -> Caller<'a> {
    Caller {
        plugin,
        kind: KindCode::Plane,
        name,
        instance,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now(),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    }
}

/// Retries every 10 s up to `stop_at` attempts; asserts it is asked for the push site only.
struct Every10s {
    stop_at: u32,
}

impl RetryPolicy for Every10s {
    fn next(&self, site: RetrySite, attempt: u32, _err: &PortError) -> Retry {
        assert_eq!(site, RetrySite::PlanePush);
        if attempt >= self.stop_at {
            Retry::Stop
        } else {
            Retry::After(Duration::from_secs(10))
        }
    }
}

/// One queued push as a plane writes it: POST to `url`, no headers, an empty body.
fn push(url: &str) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(tag::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, url).unwrap();
    recs.put(plane::BODY, b"").unwrap();
    recs.as_bytes().to_vec()
}

/// The callback end, behind the real connector sink: answers each fetch from a script (true = 2xx,
/// false = the attempt fails) and records who it was fetched as and where.
#[derive(Default)]
struct Script {
    answers: Mutex<Vec<bool>>,
    seen: Mutex<Vec<(String, u64, String)>>,
    calls: AtomicU32,
}

impl Script {
    fn answering(answers: &[bool]) -> Arc<Self> {
        let mut answers = answers.to_vec();
        answers.reverse();
        Arc::new(Self {
            answers: Mutex::new(answers),
            ..Self::default()
        })
    }
}

impl Script {
    /// This double as the [`PlaneFetch`] the sink rides.
    fn plane_fetch(self: Arc<Self>) -> PlaneFetch {
        PlaneFetch::new(move |who, request| {
            let me = Arc::clone(&self);
            Box::pin(async move { me.fetch(who, request).await })
        })
    }

    fn fetch<'a>(
        &'a self,
        who: &'a Caller<'_>,
        request: PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.seen.lock().unwrap().push((
            who.name.to_string(),
            who.instance,
            request.url.to_string(),
        ));
        let ok = self.answers.lock().unwrap().pop().unwrap_or(true);
        Box::pin(async move {
            if ok {
                Ok(PlaneFetchReply {
                    status: 204,
                    headers: Vec::new(),
                    body: SecureVec::zeroed(0),
                })
            } else {
                Err(PortError::Call(CallError::Deadline))
            }
        })
    }
}

/// The real connector sink over `fetch`.
fn sink(fetch: &Arc<Script>) -> ConnectorPushSink {
    ConnectorPushSink::new(Arc::new(Arc::clone(fetch).plane_fetch()))
}

async fn queue(stop_at: u32) -> StorePushQueue {
    StorePushQueue::with_clock(
        crate::real_store::core().await,
        Arc::new(Every10s { stop_at }),
        clock,
    )
}

#[tokio::test]
async fn a_push_is_delivered_once_under_the_live_instance_and_leaves_the_queue() {
    let q = queue(8).await;
    let old = caller("busbar-plane-a2a", "agents", 3);
    q.enqueue(&old, 60, &push("https://callback.test/recs"))
        .await
        .unwrap();
    // A restart: another runtime id, the same configured name, the same queue.
    let live = caller("busbar-plane-a2a", "agents", 9);
    assert_eq!(q.queued(&live).await.unwrap(), 1);
    let fetch = Arc::new(Script::default());
    let sink = sink(&fetch);
    let round = q.deliver_due(&live, &sink).await.unwrap();
    assert_eq!(
        round,
        Round {
            delivered: 1,
            retried: 0,
            dropped: vec![],
            finished: vec![Finished {
                reference: None,
                outcome: PUSH_DELIVERED,
            }],
        }
    );
    assert_eq!(
        *fetch.seen.lock().unwrap(),
        vec![(
            "agents".to_string(),
            9,
            "https://callback.test/recs".to_string()
        )]
    );
    assert_eq!(q.queued(&live).await.unwrap(), 0);
    assert_eq!(q.deliver_due(&live, &sink).await.unwrap(), Round::default());
}

#[tokio::test]
async fn a_failed_attempt_waits_its_backoff_then_is_retried() {
    let q = queue(8).await;
    let who = caller("p", "a", 1);
    q.enqueue(&who, 600, &push("https://callback.test/x"))
        .await
        .unwrap();
    let fetch = Script::answering(&[false, true]);
    let sink = sink(&fetch);
    let round = q.deliver_due(&who, &sink).await.unwrap();
    assert_eq!((round.delivered, round.retried), (0, 1));
    // Not due yet: nothing is attempted.
    advance(5);
    assert_eq!(q.deliver_due(&who, &sink).await.unwrap(), Round::default());
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 1);
    advance(5);
    let round = q.deliver_due(&who, &sink).await.unwrap();
    assert_eq!(round.delivered, 1);
    assert_eq!(q.queued(&who).await.unwrap(), 0);
}

#[tokio::test]
async fn the_policy_giving_up_drops_the_row() {
    let q = queue(2).await;
    let who = caller("p", "b", 1);
    q.enqueue(&who, 600, &push("https://callback.test/x"))
        .await
        .unwrap();
    let fetch = Script::answering(&[false, false]);
    let sink = sink(&fetch);
    assert_eq!(q.deliver_due(&who, &sink).await.unwrap().retried, 1);
    advance(10);
    let round = q.deliver_due(&who, &sink).await.unwrap();
    assert_eq!(round.dropped, vec![Dropped::GaveUp]);
    assert_eq!(q.queued(&who).await.unwrap(), 0);
}

#[tokio::test]
async fn a_push_past_its_ttl_is_dropped_undelivered() {
    use crate::persistence::test_backend::{attach, Backend};

    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let q = StorePushQueue::new(store, Arc::new(Every10s { stop_at: 8 }));
    let who = caller("p", "c", 1);
    q.enqueue(&who, 30, &push("https://callback.test/x"))
        .await
        .unwrap();
    backend.now.store(START + 30, Ordering::SeqCst);
    let fetch = Arc::new(Script::default());
    let sink = sink(&fetch);
    let round = q.deliver_due(&who, &sink).await.unwrap();
    assert_eq!(round.dropped, vec![Dropped::Expired]);
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 0);
    assert_eq!(q.queued(&who).await.unwrap(), 0);
}

#[tokio::test]
async fn rows_are_kept_per_configured_name_and_forgotten_with_it() {
    let q = queue(8).await;
    let a = caller("p", "one", 1);
    let b = caller("p", "two", 1);
    let other_plugin = caller("q", "one", 1);
    q.enqueue(&a, 60, b"1").await.unwrap();
    q.enqueue(&a, 60, b"2").await.unwrap();
    q.enqueue(&b, 60, b"3").await.unwrap();
    assert_eq!(q.queued(&a).await.unwrap(), 2);
    assert_eq!(q.queued(&other_plugin).await.unwrap(), 0);
    assert_eq!(q.forget(&a).await.unwrap(), 2);
    assert_eq!(q.queued(&a).await.unwrap(), 0);
    assert_eq!(q.queued(&b).await.unwrap(), 1);
}

#[tokio::test]
async fn an_oversized_or_empty_push_is_refused() {
    let q = queue(8).await;
    let who = caller("p", "d", 1);
    assert_eq!(
        q.enqueue(&who, 60, &vec![0; MAX_PUSH + 1]).await,
        Err(RecordsDenied::TooLarge)
    );
    assert_eq!(q.enqueue(&who, 60, b"").await, Err(RecordsDenied::Invalid));
    assert_eq!(q.queued(&who).await.unwrap(), 0);
}

/// Removal can race an already-started connector attempt. Its failure must not recreate the row.
/// The callback end forgets the row while its attempt is in flight, then fails the attempt.
struct ForgetDuringDelivery(Arc<StorePushQueue>);

impl ForgetDuringDelivery {
    /// This double as the [`PlaneFetch`] the sink rides.
    fn plane_fetch(self: Arc<Self>) -> PlaneFetch {
        PlaneFetch::new(move |who, request| {
            let me = Arc::clone(&self);
            Box::pin(async move { me.fetch(who, request).await })
        })
    }

    fn fetch<'a>(
        &'a self,
        who: &'a Caller<'_>,
        _request: PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>> {
        Box::pin(async move {
            assert_eq!(self.0.forget(who).await.unwrap(), 1);
            Err(PortError::Call(CallError::Deadline))
        })
    }
}

#[tokio::test]
async fn failed_delivery_does_not_resurrect_a_forgotten_push() {
    let q = Arc::new(queue(8).await);
    let who = caller("p", "removed-during-delivery", 1);
    q.enqueue(&who, 600, &push("https://callback.test/removed"))
        .await
        .unwrap();
    let forgetting = ConnectorPushSink::new(Arc::new(
        Arc::new(ForgetDuringDelivery(Arc::clone(&q))).plane_fetch(),
    ));
    let round = q.deliver_due(&who, &forgetting).await.unwrap();
    assert_eq!(round.retried, 0, "the removed row was not rescheduled");
    assert_eq!(q.queued(&who).await.unwrap(), 0);
    advance(10);
    let fetch = Arc::new(Script::default());
    let sink = sink(&fetch);
    assert_eq!(q.deliver_due(&who, &sink).await.unwrap(), Round::default());
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 0);
}

/// FORMATS (VERSIONS-ARE-155-PLUS-ONE): push rows are born in 1.6.0, so the row this build writes is
/// version 1 and it is the only version read. The development builds' rows (their version 1 with
/// a seconds schedule, their version 2) never reach this build: a store a development build wrote
/// is refused at boot by its retired manifest namespace.
#[test]
fn a_push_row_is_version_one_and_no_other_version_is_read() {
    let row = super::envelope(5, 7_000, 3, None, b"recs");
    let bytes = row.expose(&crate::seal::lend()).clone();
    assert_eq!(bytes[0], 1, "the row this build writes is version 1");
    let read = super::decode(b"k".to_vec(), busbar_contract::Secret::new(bytes.clone()))
        .expect("its own row reads");
    assert_eq!((read.expires_at, read.next_at, read.attempt), (5, 7_000, 3));
    assert!(read.pinned.is_none());
    assert_eq!(read.recs, b"recs".to_vec());
    let mut other = bytes;
    other[0] = 2;
    assert!(super::decode(b"k".to_vec(), busbar_contract::Secret::new(other)).is_none());
}

/// MAX_PUSH_TTL_S, the longest a push is kept (the record horizon): a push asking exactly the
/// horizon keeps it, one asking a second more is held to it, and no TTL (0) means the horizon.
#[tokio::test]
async fn a_push_ttl_is_kept_at_max_push_ttl_s_and_one_second_more_is_held_to_it() {
    use crate::persistence::test_backend::{attach, Backend};

    assert_eq!(super::MAX_PUSH_TTL_S, crate::plugin_records::MAX_TTL_S);
    assert_eq!(super::MAX_PUSH_TTL_S, 30 * 24 * 60 * 60);
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let q = StorePushQueue::new(store, Arc::new(Every10s { stop_at: 8 }));
    let under = caller("p", "ttl-under", 1);
    q.enqueue(
        &under,
        super::MAX_PUSH_TTL_S - 1,
        &push("https://callback.test/x"),
    )
    .await
    .unwrap();
    assert_eq!(
        only_expiry(&q, &under).await,
        START + super::MAX_PUSH_TTL_S - 1
    );
    let at = caller("p", "ttl-at", 1);
    q.enqueue(&at, super::MAX_PUSH_TTL_S, &push("https://callback.test/x"))
        .await
        .unwrap();
    assert_eq!(only_expiry(&q, &at).await, START + super::MAX_PUSH_TTL_S);
    let over = caller("p", "ttl-over", 1);
    q.enqueue(
        &over,
        super::MAX_PUSH_TTL_S + 1,
        &push("https://callback.test/x"),
    )
    .await
    .unwrap();
    assert_eq!(
        only_expiry(&q, &over).await,
        START + super::MAX_PUSH_TTL_S,
        "a TTL past the horizon is held to it"
    );
    let none = caller("p", "ttl-none", 1);
    q.enqueue(&none, 0, &push("https://callback.test/x"))
        .await
        .unwrap();
    assert_eq!(only_expiry(&q, &none).await, START + super::MAX_PUSH_TTL_S);
}

/// The expiry (UNIX seconds) of `who`'s one queued push.
async fn only_expiry(q: &StorePushQueue, who: &Caller<'_>) -> u64 {
    let rows = q.rows(who).await.unwrap();
    assert_eq!(rows.len(), 1);
    rows[0].expires_at
}

/// IF §12.9: one delivery round attempts at most 64 rows; the 65th waits for the next round.
#[tokio::test]
async fn a_delivery_round_attempts_exactly_sixty_four_rows_and_leaves_the_sixty_fifth() {
    assert_eq!(super::ROUND, 64);
    let q = queue(8).await;
    let who = caller("p", "round-64", 1);
    for n in 0..65 {
        q.enqueue(&who, 600, &push(&format!("https://callback.test/{n}")))
            .await
            .unwrap();
    }
    assert_eq!(q.queued(&who).await.unwrap(), 65);
    let fetch = Arc::new(Script::default());
    let sink = sink(&fetch);
    let round = q.deliver_due(&who, &sink).await.unwrap();
    assert_eq!(round.delivered, 64, "the round stops at 64");
    assert_eq!(q.queued(&who).await.unwrap(), 1, "the 65th is left");
    let round = q.deliver_due(&who, &sink).await.unwrap();
    assert_eq!(round.delivered, 1, "the next round takes it");
    assert_eq!(q.queued(&who).await.unwrap(), 0);
}

/// §12.5: a queued push is kept 30 days at most (2,592,000 s): no ttl, a ttl of exactly 30 days and a longer
/// one all expire at 30 days; a shorter one expires when it states.
#[tokio::test]
async fn a_queued_push_is_kept_thirty_days_at_most_whatever_ttl_it_states() {
    use crate::persistence::test_backend::{attach, Backend};

    assert_eq!(super::MAX_PUSH_TTL_S, 2_592_000);
    let backend = Arc::new(Backend::default());
    backend.now.store(START, Ordering::SeqCst);
    let store = Arc::new(attach(Arc::clone(&backend)).await);
    let q = StorePushQueue::new(store, Arc::new(Every10s { stop_at: 8 }));
    let who = caller("p", "ttl-30-days", 1);
    for ttl_s in [2_591_999, 0, 2_592_000, 2_592_001] {
        q.enqueue(&who, ttl_s, &push("https://callback.test/x"))
            .await
            .unwrap();
    }
    let mut expiries: Vec<u64> = q
        .rows(&who)
        .await
        .unwrap()
        .iter()
        .map(|row| row.expires_at)
        .collect();
    expiries.sort_unstable();
    assert_eq!(
        expiries,
        vec![
            START + 2_591_999,
            START + 2_592_000,
            START + 2_592_000,
            START + 2_592_000
        ]
    );
}
