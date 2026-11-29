// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Designer 1A CHANGE c-b: the /metrics scrape's many-bucket read stays inside a store's per-read
//! bound. A store that answers `Overloaded` to any point read naming more addresses than its scan
//! limit still serves a 100-bucket read, and every cell reads exactly as it reads alone.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Failure, Page,
    PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};

use super::*;
use crate::off_path::governance::persistence::node_cells::node_cell_puts;

/// The store's per-read bound, and the scan limit the store is attached with.
const BOUND: usize = 8;
const BUCKETS: usize = 100;
const WINDOW: u64 = 1_764_000_000;

/// The in-memory Store; while armed, it refuses any point read of more than [`BOUND`] addresses
/// (startup and seeding run unarmed: only the read under test is bounded).
struct Bounded {
    inner: Arc<dyn PersistenceBackend>,
    armed: AtomicBool,
    widest: AtomicUsize,
}

impl PersistenceBackend for Bounded {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        if !self.armed.load(Ordering::Relaxed) {
            return self.inner.read(request);
        }
        self.widest
            .fetch_max(request.addresses.len(), Ordering::Relaxed);
        if request.addresses.len() > BOUND {
            return Box::pin(async { Err(Failure::Overloaded) });
        }
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn commit(&self, candidate: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        self.inner.commit(candidate, key)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
}

async fn bounded_store(backend: Arc<dyn PersistenceBackend>) -> Arc<CoreStore> {
    use crate::persistence::startup::{Progress, Startup};
    let mut startup = Startup::new(
        backend,
        crate::persistence::facade::Limits {
            pending_operations: 1024,
            conflict_retries: 8,
            scan_items: BOUND,
            scan_bytes: 1024 * 1024,
        },
        true,
    )
    .expect("valid native test storage authority");
    loop {
        match startup.advance().await.expect("native storage startup") {
            Progress::Advanced => {}
            Progress::Admitted => break,
            other => panic!("test startup did not admit: {other:?}"),
        }
    }
    startup.store().expect("admitted core store")
}

fn bucket(n: usize) -> String {
    format!("acme-scrape-{n:03}")
}

fn widget_cell(bucket: &str) -> UsageCell {
    UsageCell {
        bucket: bucket.to_owned(),
        window: WINDOW,
        lane: "widget-lane".into(),
        counter: Counter::Unit("widgets".into()),
        era: String::new(),
    }
}

/// A 100-bucket read over a store with a per-read bound of 8 is served (every guard read fits the
/// bound), and each bucket's cell reads exactly what a single-bucket read of it reads.
#[tokio::test]
async fn a_store_with_a_small_read_bound_serves_a_100_bucket_read() {
    let backend = Arc::new(Bounded {
        inner: crate::real_store::native_backend().await,
        armed: AtomicBool::new(false),
        widest: AtomicUsize::new(0),
    });
    let store = bounded_store(backend.clone()).await;
    let names: Vec<String> = (0..BUCKETS).map(bucket).collect();
    // One node usage row per bucket (and two on every tenth), so the guards carry node rows too.
    for (n, name) in names.iter().enumerate() {
        let cell = widget_cell(name);
        for node in 1..=(1 + u64::from(n.is_multiple_of(10))) {
            let write = node_cell_puts(node, [(&cell, (n as i128 + 1) * MICROS)], &BTreeMap::new())
                .expect("the batch's rows");
            let candidate = prepare(&store, Vec::new(), write.mutations).expect("a candidate");
            let result = store.submit(candidate).await.expect("admitted").result;
            assert!(
                matches!(decided(&result), Ok(Some(Landed::Applied))),
                "the batch lands: {result:?}"
            );
        }
    }
    let asked: Vec<&str> = names.iter().map(String::as_str).collect();
    backend.armed.store(true, Ordering::Relaxed);
    let cells = read_ledger_cells(&store, &asked, WINDOW)
        .await
        .expect("a 100-bucket read fits a store's per-read bound");
    assert_eq!(cells.len(), BUCKETS);
    assert!(
        backend.widest.load(Ordering::Relaxed) <= BOUND,
        "every read stays inside the bound"
    );
    backend.armed.store(false, Ordering::Relaxed);
    for (n, (name, cell)) in names.iter().zip(&cells).enumerate() {
        let alone = read_ledger_cell(&store, name, WINDOW)
            .await
            .expect("one bucket reads");
        assert_eq!(
            cell.reading().expect("sums"),
            alone.reading().expect("sums"),
            "{name} reads as it reads alone"
        );
        let nodes = 1 + usize::from(n.is_multiple_of(10));
        assert_eq!(cell.usage.len(), nodes, "{name}: its node rows");
        assert_eq!(
            cell.expects.len(),
            alone.expects.len(),
            "{name}: the same observation"
        );
        assert!(
            cell.usage
                .iter()
                .all(|row| row.total == (n as i128 + 1) * MICROS),
            "{name}: its totals"
        );
    }
}
