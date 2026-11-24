// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared native admission for fixture-owned backends; no application or plugin wiring.
use std::sync::Arc;

pub(crate) async fn core_over(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<busbar_kernel::persistence::facade::CoreStore> {
    let mut startup = busbar_kernel::persistence::startup::Startup::new(
        backend,
        busbar_kernel::persistence::facade::Limits {
            pending_operations: 1024,
            conflict_retries: 8,
            scan_items: 128,
            scan_bytes: 1024 * 1024,
        },
        true,
    )
    .expect("valid native test storage authority");
    // A `Pending` is transient on the shared fixture dataset (a live first-start owner not yet
    // published, or a busy store). Wait it out up to the kernel's own takeover window
    // (`FIRST_START_STALL`) plus slack, then fail loudly.
    let bound =
        busbar_kernel::persistence::startup::FIRST_START_STALL + std::time::Duration::from_secs(10);
    let began = std::time::Instant::now();
    loop {
        use busbar_kernel::persistence::startup::Progress;
        match startup.advance().await.expect("native storage startup") {
            Progress::Advanced => {}
            Progress::Admitted => break,
            Progress::Pending if began.elapsed() < bound => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Progress::Pending => panic!(
                "test startup did not admit: Pending after {:?}",
                began.elapsed()
            ),
            other => panic!("test startup did not admit: {other:?}"),
        }
    }
    startup.store().expect("admitted core store")
}

/// A core store over a born dataset: admitted, with its first start (if it owns one) frozen
/// on an empty plan and published. A second node over the same dataset waits
/// (`Progress::Pending`) on a live first-start owner that has not published
/// (FIRST-START-TAKEOVER §2.1), so multi-node fixtures admit each node through this.
pub(crate) async fn started(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<busbar_kernel::persistence::facade::CoreStore> {
    use busbar_kernel::persistence::startup::Progress;
    let core = core_over(backend).await;
    if let Some(first_start) = core.first_start() {
        assert_eq!(
            first_start.freeze(Vec::new()).await,
            Ok(Progress::Advanced),
            "the empty first-start plan freezes"
        );
        assert_eq!(
            first_start.publish().await,
            Ok(Progress::Advanced),
            "the empty first start publishes"
        );
    }
    core
}
