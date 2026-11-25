// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance` off-path code, one section per governance area: what runs once per boot,
//! recovery, configuration or operator-issued control-plane operation, never per request.

// M10 cold path (plan step C1), wired at SW: test-only until then, as the dead-code escape
// ratchet (tests/arch/escapes.json) admits no new `expect(dead_code)`.
#[cfg(test)]
pub(crate) mod correction_candidate;

/// Candidate plans built per correction call (the first plus rebuilds after a row changed under
/// it), and the bound on ledger_correction's re-judge of a view that kept changing (money/FL).
pub(crate) const PLAN_ATTEMPTS: usize = 8;

pub(crate) mod drain;
pub(crate) mod ledger;
pub(crate) mod ledger_correction;
pub(crate) mod persistence;
pub(crate) mod principal_transition;
pub(crate) mod raw_recovery;
pub(crate) mod recovery;
pub(crate) mod runtime;
pub(crate) mod selected_policy;
pub(crate) mod self_serve;
pub(crate) mod state;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod test_recorders;
pub(crate) mod unit_checkpoint;
pub mod unit_checkpoint_store;
pub mod units;
