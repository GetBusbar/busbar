// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PUSH-DELIVERY: the per-instance delivery worker over the real queue, the real connector sink and the production
//! retry policy (`retry::Policy`), with only the network played by a fake fetch.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::secure::SecureVec;
use busbar_plugin_abi::fail::refused::R_DENIED;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::plane::tag as plane;
use busbar_plugin_abi::records::{tag, Reply, Writer};
use tokio::sync::mpsc;

use super::{worker, ConnectorPushSink, StorePushQueue};
use crate::plane_driver::port_fetch::{PlaneFetch, PlaneFetchReply, PlaneFetchRequest};
use crate::plane_driver::port_intents::Namespace;
use crate::retry::{Policy, PortError, RetryPolicy};

/// How the fake callback end answers every attempt.
#[derive(Clone, Copy)]
enum Answer {
    Accepted,
    /// The connector's guard (or the receiver) refused the destination.
    Refused,
    /// A transient failure (a transport error, a 5xx or a 429 as the sink classifies it).
    Failed,
}

/// The network, played: answers each fetch with `answer` and reports the instant it was asked.
struct Fetch {
    answer: Answer,
    asked: mpsc::UnboundedSender<Instant>,
    urls: Mutex<Vec<String>>,
}

impl Fetch {
    /// This double as the [`PlaneFetch`] the sink rides.
    fn plane_fetch(self: Arc<Self>) -> PlaneFetch {
        PlaneFetch::new(move |who, request| {
            let me = Arc::clone(&self);
            Box::pin(async move { me.fetch(who, request).await })
        })
    }

    fn fetch<'a>(
        &'a self,
        _who: &'a Caller<'_>,
        request: PlaneFetchRequest<'a>,
    ) -> BoxFut<'a, Result<PlaneFetchReply, PortError>> {
        let _ = self.asked.send(Instant::now());
        self.urls.lock().unwrap().push(request.url.to_owned());
        let answer = self.answer;
        Box::pin(async move {
            match answer {
                Answer::Accepted => Ok(PlaneFetchReply {
                    status: 204,
                    headers: Vec::new(),
                    body: SecureVec::zeroed(0),
                }),
                Answer::Refused => Err(PortError::Refused {
                    code: R_DENIED,
                    text: "the destination guard refused the callback".into(),
                    error: None,
                }),
                Answer::Failed => Ok(PlaneFetchReply {
                    status: 503,
                    headers: Vec::new(),
                    body: SecureVec::zeroed(0),
                }),
            }
        })
    }
}

fn push(url: &str) -> Vec<u8> {
    let mut recs = Reply::new();
    recs.put_text(tag::H_METHOD, "POST").unwrap();
    recs.put_text(plane::PUSH_URL, url).unwrap();
    recs.put_pair(tag::PAIR, "content-type", b"application/json")
        .unwrap();
    recs.put(plane::BODY, b"{}").unwrap();
    recs.as_bytes().to_vec()
}

fn namespace(name: &str) -> Namespace {
    Namespace {
        plugin: Arc::from("busbar-plane-test"),
        name: Arc::from(name),
        instance: 7,
        slot: 0,
    }
}

/// A queue over the real store and the production retry policy, its worker for `name` started on this runtime,
/// and the channel of every attempt's instant.
async fn started(
    name: &str,
    answer: Answer,
) -> (
    Arc<StorePushQueue>,
    Namespace,
    mpsc::UnboundedReceiver<Instant>,
    tokio::task::JoinHandle<()>,
) {
    let policy: Arc<dyn RetryPolicy> = Arc::new(Policy::default());
    let queue = Arc::new(StorePushQueue::new(
        crate::real_store::core().await,
        Arc::clone(&policy),
    ));
    let (asked, attempts) = mpsc::unbounded_channel();
    let fetch = Arc::new(Fetch {
        answer,
        asked,
        urls: Mutex::default(),
    });
    let who = namespace(name);
    let worker = tokio::spawn(worker::run(
        Arc::clone(&queue),
        who.clone(),
        ConnectorPushSink::new(Arc::new(fetch.plane_fetch())),
        policy,
        None,
    ));
    (queue, who, attempts, worker)
}

/// The bound a woken worker delivers within. Generous for a loaded build machine; the worker never sleeps on a
/// timer while nothing is queued, so only the wake can meet it.
const WOKEN_WITHIN: Duration = Duration::from_secs(5);

/// An enqueue wakes the worker of its configured name: with nothing queued the worker sleeps on no timer, so the
/// delivery that follows the enqueue can only be the wake's. The push is delivered once and leaves the queue.
#[tokio::test]
async fn push_delivery_an_enqueue_wakes_its_worker_and_the_push_is_delivered_once() {
    let (queue, who, mut attempts, worker) = started("woken", Answer::Accepted).await;
    // Idle: nothing is queued, nothing is attempted.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), attempts.recv())
            .await
            .is_err(),
        "an idle worker attempted a delivery"
    );
    queue
        .enqueue(&who.caller(), 60, &push("https://callback.test/woken"))
        .await
        .unwrap();
    tokio::time::timeout(WOKEN_WITHIN, attempts.recv())
        .await
        .expect("the enqueue woke the worker and it delivered")
        .expect("an attempt");
    // Delivered: the row leaves the queue and no second attempt follows.
    let deadline = Instant::now() + WOKEN_WITHIN;
    while queue.queued(&who.caller()).await.unwrap() != 0 {
        assert!(
            Instant::now() < deadline,
            "the delivered push stayed queued"
        );
        tokio::task::yield_now().await;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(1_000), attempts.recv())
            .await
            .is_err(),
        "a delivered push was attempted again"
    );
    worker.abort();
}

/// Another configured name's enqueue does not wake this worker.
#[tokio::test]
async fn push_delivery_a_worker_is_woken_only_by_its_own_names_pushes() {
    let (queue, _who, mut attempts, worker) = started("own-name", Answer::Accepted).await;
    let other = namespace("other-name");
    queue
        .enqueue(&other.caller(), 60, &push("https://callback.test/other"))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1_000), attempts.recv())
            .await
            .is_err(),
        "a worker delivered another name's push"
    );
    assert_eq!(queue.queued(&other.caller()).await.unwrap(), 1);
    worker.abort();
}

/// A refused destination (the guard, or a 4xx) is never retried: one attempt, then the row is dropped.
#[tokio::test]
async fn push_delivery_a_refused_destination_is_attempted_once_and_never_retried() {
    let (queue, who, mut attempts, worker) = started("refused", Answer::Refused).await;
    queue
        .enqueue(&who.caller(), 60, &push("https://callback.test/refused"))
        .await
        .unwrap();
    tokio::time::timeout(WOKEN_WITHIN, attempts.recv())
        .await
        .expect("the refused push was attempted")
        .expect("an attempt");
    // Past the whole retry schedule (250 ms then 500 ms, each with up to 20% jitter): nothing more.
    assert!(
        tokio::time::timeout(Duration::from_millis(2_000), attempts.recv())
            .await
            .is_err(),
        "a refused destination was attempted again"
    );
    assert_eq!(
        queue.queued(&who.caller()).await.unwrap(),
        0,
        "the refused push was dropped"
    );
    worker.abort();
}

/// A transient failure is retried 250 ms then 500 ms later (never sooner), three attempts in all, then dropped.
#[tokio::test]
async fn push_delivery_a_failing_callback_gets_three_attempts_250_then_500_ms_apart() {
    let (queue, who, mut attempts, worker) = started("failing", Answer::Failed).await;
    queue
        .enqueue(&who.caller(), 60, &push("https://callback.test/failing"))
        .await
        .unwrap();
    let mut at = Vec::new();
    for _ in 0..3 {
        at.push(
            tokio::time::timeout(WOKEN_WITHIN, attempts.recv())
                .await
                .expect("the next attempt came")
                .expect("an attempt"),
        );
    }
    assert!(
        at[1] - at[0] >= Duration::from_millis(250),
        "the second attempt came {:?} after the first",
        at[1] - at[0]
    );
    assert!(
        at[2] - at[1] >= Duration::from_millis(500),
        "the third attempt came {:?} after the second",
        at[2] - at[1]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(2_000), attempts.recv())
            .await
            .is_err(),
        "a fourth attempt was made"
    );
    assert_eq!(queue.queued(&who.caller()).await.unwrap(), 0);
    worker.abort();
}

/// A push queued before the worker started (a previous process's) is delivered by its first round, unwoken.
#[tokio::test]
async fn push_delivery_a_push_queued_before_the_worker_started_is_delivered() {
    let policy: Arc<dyn RetryPolicy> = Arc::new(Policy::default());
    let queue = Arc::new(StorePushQueue::new(
        crate::real_store::core().await,
        Arc::clone(&policy),
    ));
    let who = namespace("left-over");
    queue
        .enqueue(&who.caller(), 60, &push("https://callback.test/left-over"))
        .await
        .unwrap();
    let (asked, mut attempts) = mpsc::unbounded_channel();
    let fetch = Arc::new(Fetch {
        answer: Answer::Accepted,
        asked,
        urls: Mutex::default(),
    });
    let worker = tokio::spawn(worker::run(
        Arc::clone(&queue),
        who.clone(),
        ConnectorPushSink::new(Arc::new(Arc::clone(&fetch).plane_fetch())),
        policy,
        None,
    ));
    tokio::time::timeout(WOKEN_WITHIN, attempts.recv())
        .await
        .expect("the left-over push was delivered")
        .expect("an attempt");
    assert_eq!(
        *fetch.urls.lock().unwrap(),
        vec!["https://callback.test/left-over".to_owned()]
    );
    worker.abort();
}

#[tokio::test]
async fn a_failed_scheduling_scan_preserves_a_completed_delivery() {
    use crate::persistence::test_backend;
    let backend = Arc::new(test_backend::Backend::default());
    let store = Arc::new(test_backend::attach(backend.clone()).await);
    let queue = StorePushQueue::new(store, Arc::new(Policy::default()));
    let who = namespace("scheduling-read-failure");
    queue
        .enqueue(&who.caller(), 60, &push("https://callback.test/ready"))
        .await
        .unwrap();
    let (asked, _attempts) = mpsc::unbounded_channel();
    let fetch = Arc::new(Fetch {
        answer: Answer::Accepted,
        asked,
        urls: Mutex::default(),
    });
    let sink = ConnectorPushSink::new(Arc::new(fetch.plane_fetch()));
    let mut observed = Vec::new();
    let scheduled = worker::once(&queue, &who, &sink, async |round| {
        observed.extend(round.finished.iter().map(|finished| finished.outcome));
        backend
            .fail_next_scan
            .store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    assert!(scheduled.is_err());
    assert_eq!(observed, [busbar_plugin_abi::plane::PUSH_DELIVERED]);
    assert_eq!(queue.queued(&who.caller()).await.unwrap(), 0);
}
