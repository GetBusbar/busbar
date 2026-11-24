// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One configured plane instance's push delivery worker (IF §12.9).
//!
//! The worker runs a [`StorePushQueue::deliver_due`] round at start (rows a previous process left), then sleeps
//! until the queue's next due row ([`StorePushQueue::next_due`]) or until an enqueue for its name wakes it
//! ([`StorePushQueue::waker`]); with nothing queued it waits on the wake (or the next reload of its instance's held push targets, every 30 s:
//! the cold path that keeps the DATA path's in-memory table current). No delivery is polled for. A push is queued on
//! the request's own task and only wakes the worker, so the data path never waits on a delivery.
//!
//! A store that cannot be read is asked again on `RetryPolicy(StoreScan)`'s schedule; once that answers Stop the
//! worker waits for the next enqueue. The worker owns no thread: root runs it as dormant maintenance and stops it
//! with the generation (an attempt in flight is dropped and its row stays queued: delivery is at-least-once).

use std::sync::Arc;
use std::time::Duration;

use busbar_plugin_abi::fail::failed::F_UNAVAILABLE;

use super::{outcome, ConnectorPushSink, Dropped, Round, StorePushQueue};
use crate::plane_driver::port::PortDriver;
use crate::plane_driver::port_intents::Namespace;
use crate::plugin_records::RecordsDenied;
use crate::retry::{PortError, Retry, RetryPolicy, RetrySite};

/// How often the worker reloads its instance's held push targets from the store.
const REFRESH: Duration = Duration::from_secs(30);

/// Deliver `who`'s queued pushes through `sink` until the task is dropped. Every push that leaves the queue is
/// audited and, when `driver` (the instance's own) is given, handed back to its plane ([`outcome`]).
pub async fn run(
    queue: Arc<StorePushQueue>,
    who: Namespace,
    sink: ConnectorPushSink,
    policy: Arc<dyn RetryPolicy>,
    driver: Option<Arc<PortDriver>>,
) {
    let wake = queue.waker(&who.caller());
    let mut failed_reads = 0;
    // The held push targets are loaded now and kept current from here (the cold path): another node's SET
    // reaches this node within one refresh, and a DATA unit never reads the store for one.
    let mut refreshed: Option<tokio::time::Instant> = None;
    loop {
        if refreshed.is_none_or(|at| at.elapsed() >= REFRESH) {
            refreshed = Some(tokio::time::Instant::now());
            if let Err(denied) = queue.refresh_targets(&who.caller()).await {
                tracing::warn!(instance = %who.name, ?denied, "the held push targets could not be read");
            }
        }
        let wait = match once(&queue, &who, &sink, async |round| {
            report(&who, round);
            for finished in &round.finished {
                outcome::audit(&who.caller(), finished);
                if let Some(driver) = &driver {
                    driver.push_outcome(finished).await;
                }
            }
        })
        .await
        {
            Ok((round, next)) => {
                failed_reads = 0;
                match next {
                    // Due now, yet the round moved nothing (a row another writer holds): the store is asked
                    // again on its own schedule rather than at once.
                    Some(wait) if wait.is_zero() && round == Round::default() => {
                        failed_reads += 1;
                        store_wait(policy.as_ref(), failed_reads)
                    }
                    next => next,
                }
            }
            Err(denied) => {
                failed_reads += 1;
                tracing::warn!(instance = %who.name, ?denied, "the push queue could not be read");
                store_wait(policy.as_ref(), failed_reads)
            }
        };
        match wait {
            Some(wait) if wait.is_zero() => tokio::task::yield_now().await,
            Some(wait) => {
                tokio::select! {
                    () = wake.notified() => {}
                    () = tokio::time::sleep(wait.min(REFRESH)) => {}
                }
            }
            // Nothing queued: the wake, or the next refresh of the held targets.
            None => {
                tokio::select! {
                    () = wake.notified() => {}
                    () = tokio::time::sleep(REFRESH) => {}
                }
            }
        }
    }
}

/// One round, then how long until the next one is due.
pub(super) async fn once(
    queue: &StorePushQueue,
    who: &Namespace,
    sink: &ConnectorPushSink,
    completed: impl std::ops::AsyncFnOnce(&Round),
) -> Result<(Round, Option<Duration>), RecordsDenied> {
    let caller = who.caller();
    let round = queue.deliver_due(&caller, sink).await?;
    // The completed round owns outcomes for rows already removed. Hand them off
    // before the independent scheduling read can fail or be cancelled.
    completed(&round).await;
    let next = queue.next_due(&caller).await?;
    Ok((round, next))
}

/// The wait before the store is read again after `failures` reads in a row did not settle; `None` = wait for
/// the next enqueue.
fn store_wait(policy: &dyn RetryPolicy, failures: u32) -> Option<Duration> {
    let unread = PortError::Failed {
        code: F_UNAVAILABLE,
        text: "the push queue could not be read".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    };
    match policy.next(RetrySite::StoreScan, failures, &unread) {
        Retry::After(wait) => Some(wait),
        Retry::Stop => None,
    }
}

/// A dropped push is named for the operator; a delivered one is not logged.
fn report(who: &Namespace, round: &Round) {
    for dropped in &round.dropped {
        let why = match dropped {
            Dropped::Expired => "its ttl passed",
            Dropped::GaveUp => "its last delivery attempt failed",
            Dropped::Refused => "its delivery was refused",
            Dropped::Unconfigured => "its instance is no longer configured",
        };
        tracing::warn!(instance = %who.name, why, "a queued plane push was dropped undelivered");
    }
}
