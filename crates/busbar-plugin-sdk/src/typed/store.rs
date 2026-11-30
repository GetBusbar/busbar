// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORE KIND, typed: a store is a database driver. It reads, scans a page, commits one candidate atomically
//! and reads its clock; core owns candidates, retries, readback and the R0 import. Requests are borrowed views
//! (`with`, inside the call's first poll); answers go through the `Values` and `Rows` sinks.

use super::{Ctx, Fail, Plugin};

/// A store.
pub trait Store: Plugin {
    /// What the store holds is lost when the process ends (`info` answers `DUR_EPHEMERAL`).
    const EPHEMERAL: bool = false;
    /// One `commit` applies whole or not at all (core refuses a store that does not say so).
    const ATOMIC_COMMIT: bool = false;
    /// Blocking local-file I/O inside its polls; never asks for host I/O.
    const BLOCKING_FILE: bool = false;
    /// The describe states the method set explicitly (always all five), before the schema.
    const STATES_METHODS: bool = false;

    /// Every request's size, before it is decoded: refuse one over the store's own input budget.
    fn admit(&self, size: usize) -> Result<(), Fail> {
        let _ = size;
        Ok(())
    }
    /// The refusal of a request core should never send (a store with its own words overrides it).
    fn refuse(bad: Bad) -> Fail {
        bad.fail()
    }
    /// The facts of the backend this instance opened, cached by core for its life.
    fn info(&self) -> InfoRec;
    /// Coherent multi-address read: `out.done(..)`, then one `out.value(..)` per address in order.
    fn read(
        &self,
        cx: Ctx<'static>,
        q: ReadReq,
        out: &mut Values,
    ) -> impl Future<Output = Result<(), Fail>> + Send;
    /// One ordered namespace page: `out.done(..)`, `out.row(..)`*, `out.next(..)` when more remain.
    fn scan(
        &self,
        cx: Ctx<'static>,
        q: ScanReq,
        out: &mut Rows,
    ) -> impl Future<Output = Result<(), Fail>> + Send;
    /// One atomic native transaction (STORE-TRANSACTIONS §2.5 M1).
    fn commit(
        &self,
        cx: Ctx<'static>,
        c: CommitReq,
    ) -> impl Future<Output = Result<Committed, Fail>> + Send;
    /// Authoritative UTC for `dataset`.
    fn clock(
        &self,
        cx: Ctx<'static>,
        dataset: [u8; 16],
    ) -> impl Future<Output = Result<ClockRec, Fail>> + Send;
}

pub use super::store_adapter::{
    Bad, CELL_RECORD, CommitReq, Held, Read, ReadReq, Rows, Scan, ScanReq, Values, migrate_admit,
    room,
};
/// The store vocabulary: the record shapes, namespaces, codes, R0 tags and cells, and the commit plumbing.
pub use crate::kinds::store::plumbing;
pub use crate::store::{
    AttemptId, CELL_BLOB, CELL_INT, CELL_NULL, CELL_REAL, CELL_TEXT, CODEC_VERSION, COMMIT_APPLIED,
    COMMIT_CAPACITY_REFUSED, COMMIT_CONDITION_CONFLICT, COMMIT_FENCED, COMMIT_OPID_CONFLICT,
    COMMIT_STALE, COMMIT_TIME_GUARD_FAILED, CellRec, ClockRec, Committed, DUR_EPHEMERAL, DUR_LOCAL,
    DUR_QUORUM, GENERATION_NS, IMPORT_NS, InfoRec, M_CLOCK, M_COMMIT, M_INFO, M_READ, M_SCAN,
    MAX_SLOTS, MUTATION_DELETE, MUTATION_DELETE_RANGE, MUTATION_PUT, PREDICATE_ABSENT,
    PREDICATE_EXACT, R0_AUDIT, R0_CREDENTIAL, R0_DENY, R0_HEAD, R0_HEADLESS, R0_KEY, R0_METERING,
    R0_REVISION, R0_ROW, R0_SUMMARY, R0_USAGE, READ_TIME_GUARD_FAILED, READ_VALUES, ReadDone,
    RowRec, SCAN_CONTINUE, SCAN_EXHAUSTED, SCAN_PAGE, SCAN_STALE, SLOT_NS, SLOT_SELF_FENCED,
    ScanDone, TIME_BEFORE, TIME_NOT_BEFORE, TimeGuard, ValueRec,
};
