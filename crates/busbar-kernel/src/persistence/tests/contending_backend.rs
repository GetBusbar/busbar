// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A test store backend that wraps the in-memory [`Backend`] and, once armed, answers a chosen
//! number of commits `ConditionConflict` (applying nothing) and makes a chosen number of scan
//! continuations stale, counting the commits and the scans it sees. It lets a test drive a retry
//! loop to exactly its published attempt bound. Test support only.

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Page, PersistenceBackend,
    PreparedCandidate, Read, ReadResult, Scan,
};

use super::facade::{CoreStore, Limits, WriterAuthority};
use super::test_backend::Backend;

pub(crate) struct Contending {
    pub(crate) inner: Arc<Backend>,
    armed: AtomicBool,
    /// Commits still to be answered `ConditionConflict`, nothing applied.
    conflicts: AtomicUsize,
    /// Scan continuations still to be made stale (the namespace changes under the scan).
    stale: AtomicUsize,
    /// Commits seen since [`Self::arm`].
    pub(crate) commits: AtomicUsize,
    /// The namespace of each first scan page seen since [`Self::arm`].
    pub(crate) scan_starts: Mutex<Vec<[u8; 16]>>,
}

impl Contending {
    pub(crate) fn new(inner: Arc<Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            armed: AtomicBool::new(false),
            conflicts: AtomicUsize::new(0),
            stale: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            scan_starts: Mutex::new(Vec::new()),
        })
    }

    /// From now on: the next `conflicts` commits conflict and the next `stale` scan continuations
    /// are stale; every commit and scan start is counted.
    pub(crate) fn arm(&self, conflicts: usize, stale: usize) {
        self.conflicts.store(conflicts, Ordering::SeqCst);
        self.stale.store(stale, Ordering::SeqCst);
        self.commits.store(0, Ordering::SeqCst);
        self.scan_starts.lock().unwrap().clear();
        self.armed.store(true, Ordering::SeqCst);
    }
}

impl PersistenceBackend for Contending {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        if self.armed.load(Ordering::SeqCst) {
            if request.generation.is_none() {
                self.scan_starts.lock().unwrap().push(request.namespace.0);
            } else if self
                .stale
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                *self
                    .inner
                    .state
                    .lock()
                    .unwrap()
                    .generations
                    .entry(request.namespace.0)
                    .or_default() += 1;
            }
        }
        self.inner.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        if self.armed.load(Ordering::SeqCst) {
            self.commits.fetch_add(1, Ordering::SeqCst);
            if self
                .conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                return Box::pin(async { Ok(Decision::ConditionConflict) });
            }
        }
        self.inner.commit(prepared, key)
    }
}

/// A `CoreStore` over `backend` as Startup hands it over (as `test_backend::attach`).
pub(crate) async fn attach(backend: &Arc<Contending>) -> CoreStore {
    let store = CoreStore::attach(
        backend.clone(),
        WriterAuthority {
            writer_epoch: 2,
            writer: [4; 16],
            execution_epoch: 3,
        },
        Limits {
            pending_operations: 16,
            conflict_retries: 2,
            scan_items: 2,
            scan_bytes: 8192,
        },
    )
    .await
    .unwrap();
    store.open_record_generation().await.unwrap();
    store
}
