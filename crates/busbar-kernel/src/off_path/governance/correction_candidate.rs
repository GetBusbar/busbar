// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 cold path, plan step C1 (dark: test-only until the SWITCH wires the admin verb to it).
//!
//! An operator usage correction (`POST /admin/adjust`) as ONE deduped store candidate: its signed
//! cell changes and its receipt commit atomically, the caller is acknowledged only after that
//! commit, and a retry under the same operation id finds the receipt and applies nothing more.
//! It keeps no recovery-book custody: no recovery event, no `sent_here`, no in-memory branch.

use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment};
use crate::governance::{MeteringRow, RecordStoreError, RecordStoreResult};
use busbar_contract::count::Count;
use busbar_contract::records::correction::UsageAddress;
use busbar_contract::records::{OpId, UsageLedger, VirtualKey};
use busbar_kernel_ledger::cost::History;
use std::future::Future;

/// One signed change of one unit on one lane of one usage row, in exact micro-units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CellDelta {
    /// The row: its bucket and window.
    pub(crate) address: UsageAddress,
    /// The lane (a plain lane, a dated cohort lane or an adjustment slot).
    pub(crate) lane: String,
    /// The unit.
    pub(crate) unit: String,
    /// The signed change, micro-units.
    pub(crate) micros: i128,
}

/// The one store candidate a correction is: predicates = the receipt of `op` absent and every
/// guard still holding; mutations = the deltas on the writing node's rows and the receipt.
#[derive(Debug, Clone)]
pub(crate) struct CorrectionCandidate<G> {
    /// The operation id: the receipt's address.
    pub(crate) op: OpId,
    /// The receipt's body: the digest of the operator's intent.
    pub(crate) receipt: [u8; 32],
    /// One guard per row read: a changed row fails the commit and nothing is applied.
    pub(crate) guards: Vec<G>,
    /// The signed changes, in (address, lane, unit) order, each once, none zero.
    pub(crate) deltas: Vec<CellDelta>,
}

/// A definitive store answer to one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Commit {
    /// Every delta and the receipt committed.
    Applied,
    /// A predicate failed (a guard, or the receipt is present): nothing was written.
    Conflict,
}

/// What the caller may acknowledge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CorrectionOutcome {
    /// This call's candidate committed, with these deltas.
    Applied(Vec<CellDelta>),
    /// The operation's receipt was already present: applied before, nothing applied now.
    AlreadyApplied,
}

/// The rows a correction reads and the one atomic write it makes. Two layouts implement it:
/// today's shared cell (one row per bucket and window) and the M10 per-node rows (one row per
/// bucket, window and node; readers sum across nodes; a writer writes only its own node's row).
pub(crate) trait CorrectionCells: Sync {
    /// What a candidate predicate holds about one read.
    type Guard: Clone + Send + Sync;
    /// The receipt body stored under `op`, if any.
    fn receipt(&self, op: OpId)
        -> impl Future<Output = RecordStoreResult<Option<[u8; 32]>>> + Send;
    /// Whether the key exists and is not deleted.
    fn key_live(
        &self,
        key_id: &str,
    ) -> impl Future<Output = RecordStoreResult<(bool, Self::Guard)>> + Send;
    /// The key's metering rows of the day (summed across nodes).
    fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> impl Future<Output = RecordStoreResult<(Vec<MeteringRow>, Self::Guard)>> + Send;
    /// The row a fresh reader sees at `at` (summed across nodes; never negative).
    fn usage(
        &self,
        at: &UsageAddress,
    ) -> impl Future<Output = RecordStoreResult<(UsageLedger, Self::Guard)>> + Send;
    /// Commit `candidate` atomically. An `Err` is an uncertain outcome.
    fn commit(
        &self,
        candidate: &CorrectionCandidate<Self::Guard>,
    ) -> impl Future<Output = RecordStoreResult<Commit>> + Send;
}

/// The operation id of a correction: derived from the admin action id when there is one, so an
/// HTTP retry of the same action names the same receipt; a fresh id otherwise.
pub(crate) fn correction_op_id(action_id: Option<&str>) -> OpId {
    let _ = action_id;
    OpId([0; 16])
}

/// The buckets a correction lands on, as today's path selects them.
pub(crate) fn correction_targets(
    cost: &crate::cost::CostBasis,
    key: &VirtualKey,
    set: &str,
    epoch_secs: u64,
) -> Vec<(String, u64)> {
    let _ = (cost, key, set, epoch_secs);
    Vec::new()
}

/// Apply one operator correction as one deduped candidate (see the module doc).
pub(crate) async fn apply_correction_candidate<C: CorrectionCells>(
    cells: &C,
    op: OpId,
    adj: &Adjustment<'_, Count>,
    targets: &[(String, u64)],
    history: Option<&History>,
    now_ms: u64,
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    let _ = (cells, op, adj, targets, history, now_ms);
    Err(RecordStoreError::fixed("M10 C1: not built yet"))
}

#[cfg(test)]
#[path = "../../governance/tests/correction_candidate_tests.rs"]
mod tests;
