// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Stable audit vocabulary tokens for chained record `outcome` and `reason` fields.

/// Admin stream: the mutation committed.
pub const OUTCOME_APPLIED: &str = "applied";
/// Admin stream: rejected due to validation or conflict; nothing changed.
pub const OUTCOME_REJECTED: &str = "rejected";
/// Cross-protocol egress: forwarded, but a caller control had no native target.
pub const OUTCOME_DEGRADED: &str = "degraded";
/// Call stream: call was dispatched upstream (may still carry a `reason`, e.g. [`REASON_UPSTREAM_FAILED`]).
pub const OUTCOME_DISPATCHED: &str = "dispatched";
/// Call stream: call was not dispatched.
pub const OUTCOME_REFUSED: &str = "refused";

/// Caller holds no grant for this capability (refused at admission).
pub const REASON_NOT_GRANTED: &str = "not_granted";

/// Caller was entitled, but the egress credential gate refused (no registration, lease, or credential).
pub const REASON_EGRESS_DENIED: &str = "egress_denied";

/// Call was dispatched and the upstream failed (paired with [`OUTCOME_DISPATCHED`]).
pub const REASON_UPSTREAM_FAILED: &str = "upstream_failed";

/// Request answered with an unsatisfied caller-ask round (paired with [`OUTCOME_REFUSED`]).
pub const REASON_CALLER_ASK_PENDING: &str = "caller_ask_pending";

/// Request answered with a task rather than a result (paired with [`OUTCOME_REFUSED`]).
pub const REASON_TASK_CREATED: &str = "task_created";

/// Request parameters were missing or malformed.
pub const REASON_MALFORMED: &str = "malformed_params";

/// Principal is no longer live (deleted, disabled, or expired).
pub const REASON_IDENTITY_NOT_LIVE: &str = "identity_not_live";

/// Registration is not serving (pending, quarantined, suspended, or errored).
pub const REASON_NOT_SERVING: &str = "not_serving";

/// Registration serves, but the requested capability drifted from its pinned artifact.
pub const REASON_ARTIFACT_DRIFTED: &str = "artifact_drifted";

/// Registry generation advanced between admission and dispatch.
pub const REASON_GENERATION_MOVED: &str = "generation_moved";
