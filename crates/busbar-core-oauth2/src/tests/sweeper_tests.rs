// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_kernel::issuer::seam::IssuerHandle;

async fn generation() -> IssuerHandle {
    crate::testkit::generation(crate::testkit::awake(
        None,
        vec![crate::testkit::RESOURCE.to_string()],
        None,
        crate::testkit::memory_store().await,
    ))
    .await
}

#[tokio::test]
async fn a_reload_leaves_exactly_one_sweeper() {
    let old = generation().await;
    let (old_sweeper, old_server) = {
        let issuer = crate::testkit::serving_of(&old);
        let probe = issuer.sweeper().expect("the seam spawns a sweeper").probe();
        (probe, Arc::downgrade(issuer.server()))
    };
    assert!(
        old_sweeper.upgrade().is_some(),
        "the first generation sweeps"
    );

    let new = generation().await;
    drop(old);

    for _ in 0..100 {
        if old_sweeper.upgrade().is_none() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        old_sweeper.upgrade().is_none(),
        "the old generation's sweeper is still running after a reload"
    );
    assert!(
        old_server.upgrade().is_none(),
        "the old generation's server outlived its generation: the sweeper leaked it"
    );

    let issuer = crate::testkit::serving_of(&new);
    let live = issuer.sweeper().expect("the new generation sweeps").probe();
    assert!(live.upgrade().is_some(), "exactly one sweeper: the new one");
}

#[tokio::test]
async fn a_generation_starts_no_task_of_its_own() {
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let before = tasks();
    let g = generation().await;
    tokio::task::yield_now().await;
    assert_eq!(
        tasks(),
        before,
        "building a generation started a task of its own; its time-driven work belongs on the \
         kernel's clock (THE DESIGN §1: one clock, which also drives every plugin's tick)"
    );
    drop(g);
}

#[tokio::test]
async fn a_dormant_generation_sweeps_nothing() {
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let before = tasks();
    let dormant = crate::testkit::generation(busbar_kernel::issuer::seam::IssuerBuild {
        public_url: None,
        ..crate::testkit::awake(
            None,
            vec![crate::testkit::RESOURCE.to_string()],
            None,
            crate::testkit::memory_store().await,
        )
    })
    .await;
    tokio::task::yield_now().await;
    assert!(
        crate::issuer::serving(&dormant).is_none(),
        "no server, so no sweeper and no clock work"
    );
    assert_eq!(tasks(), before);
}

/// BUSBAR-4023: a sweep the store cannot read for logs one WARN diagnostic and leaves the records
/// where they are; the next scheduled sweep asks the store again.
#[tokio::test]
async fn a_failed_expired_record_sweep_warns_busbar_4023_and_retries_next_tick() {
    let backend = Arc::new(crate::testkit::MemoryBackend::default());
    let store = crate::testkit::memory_store_on(Arc::clone(&backend)).await;
    let issuer = crate::issuer::Issuer::build_carrying(
        crate::testkit::identity(&crate::config::OauthAsCfg::default()),
        Some(crate::testkit::ADMIN_ORIGIN.to_string()),
        None,
        Some(&crate::testkit::custody()),
        vec![crate::testkit::RESOURCE.to_string()],
        crate::cimd::unconnected(),
        Arc::new(crate::issuer::Carried::over(store).expect("the store opens")),
    )
    .await
    .expect("the issuer builds");

    let (_guard, captured) = crate::capture_logs::capture_logs();
    backend
        .fail_scans
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let before_first = backend.scans.load(std::sync::atomic::Ordering::SeqCst);
    super::sweep_once(issuer.server(), std::time::SystemTime::now()).await;
    let after_first = backend.scans.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        after_first > before_first,
        "the sweep asked the store to scan"
    );
    super::sweep_once(issuer.server(), std::time::SystemTime::now()).await;
    assert!(
        backend.scans.load(std::sync::atomic::Ordering::SeqCst) > after_first,
        "the next tick asks the store again"
    );
    let logged = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logged.matches("BUSBAR-4023").count(),
        1,
        "one WARN BUSBAR-4023 for the failing sweeps, the repeat is quiet: {logged}"
    );
    assert!(logged.contains("WARN"), "{logged}");
}
