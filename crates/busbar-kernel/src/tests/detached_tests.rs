// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::detached::{set_worker_detached, spawn_detached, DetachedTasks};
use std::time::Duration;

struct CleanupBeforeDrain {
    tracker: std::sync::Arc<DetachedTasks>,
    observed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _payload: std::sync::Arc<()>,
}

impl Drop for CleanupBeforeDrain {
    fn drop(&mut self) {
        use std::future::Future as _;
        let mut draining = Box::pin(self.tracker.drained());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            draining.as_mut().poll(&mut context).is_pending(),
            "accepted custody cleanup must finish before drained can return"
        );
        self.observed
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn captured_runtime_spawn_from_host_thread_reserves_before_first_poll_and_releases_on_abort()
{
    use std::future::Future as _;
    let tracker = DetachedTasks::new();
    let runtime = tokio::runtime::Handle::current();
    let payload = std::sync::Arc::new(());
    let payload_lifetime = std::sync::Arc::downgrade(&payload);
    let cleaned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let custody = CleanupBeforeDrain {
        tracker: tracker.clone(),
        observed: cleaned.clone(),
        _payload: payload,
    };
    let spawning_tracker = tracker.clone();
    let task = std::thread::spawn(move || {
        spawning_tracker.spawn_on(&runtime, async move {
            let _custody = custody;
            std::future::pending::<()>().await;
        })
    })
    .join()
    .expect("the ordinary host thread schedules on the captured reactor");
    let mut draining = Box::pin(tracker.drained());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        draining.as_mut().poll(&mut context).is_pending(),
        "custody exists before the current-thread runtime can poll its task"
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    draining.await;
    assert!(cleaned.load(std::sync::atomic::Ordering::Acquire));
    assert!(
        payload_lifetime.upgrade().is_none(),
        "unpolled work and its custody both drop"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn captured_runtime_closed_before_spawn_drops_the_work_and_its_reservation() {
    let tracker = DetachedTasks::new();
    let payload = std::sync::Arc::new(());
    let payload_lifetime = std::sync::Arc::downgrade(&payload);
    let spawning_tracker = tracker.clone();
    let task = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        drop(runtime);
        spawning_tracker.spawn_on(&handle, async move { drop(payload) })
    })
    .join()
    .unwrap();
    assert!(task.await.unwrap_err().is_cancelled());
    tracker.drained().await;
    assert!(payload_lifetime.upgrade().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn drained_waits_for_completion_and_settles_on_abort() {
    let t = DetachedTasks::new();
    set_worker_detached(t.clone());

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let h = spawn_detached(async move {
        let _ = rx.await;
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), t.drained())
            .await
            .is_err(),
        "drained() must wait while a tracked task is live"
    );
    let _ = tx.send(());
    let _ = h.await;
    tokio::time::timeout(Duration::from_secs(1), t.drained())
        .await
        .expect("drained() must resolve once the tracked task completes");

    let h = spawn_detached(async {
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    h.abort();
    tokio::time::timeout(Duration::from_secs(1), t.drained())
        .await
        .expect("an aborted tracked task must settle the drain");
}

#[tokio::test(flavor = "current_thread")]
async fn untracked_thread_spawns_plainly() {
    assert!(crate::detached::worker_detached().is_none());
    let h = spawn_detached(async { 7 });
    assert_eq!(h.await.unwrap(), 7);
    let t = DetachedTasks::new();
    tokio::time::timeout(Duration::from_millis(100), t.drained())
        .await
        .expect("an empty tracker drains immediately");
}

#[tokio::test(flavor = "current_thread")]
async fn worker_shutdown_registers_and_fires_and_none_never_does() {
    use crate::detached::{set_worker_shutdown, shutdown_fired, worker_shutdown};

    use std::future::Future as _;
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};

    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&flag));
    let mut context = Context::from_waker(&waker);

    let mut absent = pin!(shutdown_fired(None));
    assert!(
        absent.as_mut().poll(&mut context).is_pending(),
        "with no watch registered the shutdown arm must be inert"
    );

    let (tx, rx) = tokio::sync::watch::channel(false);
    set_worker_shutdown(rx);
    let captured = worker_shutdown().expect("the registered watch is readable on this thread");
    let mut pending = pin!(shutdown_fired(Some(captured)));
    assert!(
        pending.as_mut().poll(&mut context).is_pending(),
        "shutdown_fired must wait while the level is false"
    );
    assert!(!flag.0.load(Ordering::SeqCst), "false watch stays asleep");

    tx.send(true)
        .expect("the shutdown receivers are still alive");
    assert!(
        flag.0.load(Ordering::SeqCst),
        "the pending waiter was woken"
    );
    assert!(
        pending.as_mut().poll(&mut context).is_ready(),
        "the woken future resolves once the level flips true"
    );
    assert!(
        pin!(shutdown_fired(worker_shutdown()))
            .poll(&mut context)
            .is_ready(),
        "a receiver captured after the flip observes the current level"
    );

    let (tx2, rx2) = tokio::sync::watch::channel(false);
    drop(tx2);
    assert!(
        pin!(shutdown_fired(Some(rx2)))
            .poll(&mut context)
            .is_ready(),
        "a closed watch counts as fired"
    );
}
