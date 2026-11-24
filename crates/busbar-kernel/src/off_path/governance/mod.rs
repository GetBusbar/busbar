// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `governance` off-path code, one section per governance area: what runs once per boot,
//! recovery, configuration or operator-issued control-plane operation, never per request.

// M10 cold path (plan step C1), wired at SW: test-only until then, as the dead-code escape
// ratchet (tests/arch/escapes.json) admits no new `expect(dead_code)`.
#[cfg(test)]
pub(crate) mod correction_candidate;
// M10 cold path (step C2): corrections as their own signed row kind; the one ledger reader and
// the below-zero repair, called by the dark hydrate facade and cold tick (dark until SW).
pub(crate) mod correction_rows;
// C2: C1's correction cells over the correction rows (test-only until SW, as C1).
#[cfg(test)]
pub(crate) mod correction_cells;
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
