// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared host-record conditions, verdicts and retention vocabulary for every plugin kind.

pub mod shapes;

mod recovery;

/// The opt-in recovery poll record codec, moved out of the old plugin interface folder `abi/`
/// (its old path `abi::sdk::recovery` is gone: a plugin-facing module never names this one).
pub use recovery::{poll_record, poll_target};

/// The required pre-state and the transaction decision: plugin interface, defined with the plane's
/// conditional record codec; named here for the host's record stores.
pub use crate::abi::sdk::plane::conditional::{Decision, Expected};

/// Retain active records: only terminal rows older than the cutoff are eligible for removal.
pub const RETENTION_TERMINAL_ONLY: u32 = 1;

/// Diagnostic for reuse of a logical operation identity with a different body.
pub const DIAG_OPID_CONFLICT: &str = "STORE_OPID_CONFLICT";

/// Shared conditional host-record codec.
pub mod conditional;
/// Shared logical operation fingerprints and replay results.
pub mod dedupe;

/// Why a host-record call answered without its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordFailure {
    /// FAILED: the store's text. For an `op_id`-carrying write this proves nothing (S5): the commit
    /// may have landed, so the caller replays the same `op_id` with the same body.
    Failed(String),
    /// REFUSED: the store would not take the op; its text. For an `op_id`-carrying write, decided
    /// before commit: nothing applied and nothing recorded (S3, S5).
    Refused(String),
    /// The `op_id` was already used with different value fields (`STORE_OPID_CONFLICT`); nothing
    /// applied.
    Conflict,
    /// The instance is at its `max_inflight`: REFUSED without a crossing.
    Overloaded,
    /// The instance faulted, or the op did not answer within its deadline.
    Fault(String),
}

impl std::fmt::Display for RecordFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(t) => write!(f, "the store failed the op: {t}"),
            Self::Refused(t) => write!(f, "the store refused the op: {t}"),
            Self::Conflict => f.write_str(DIAG_OPID_CONFLICT),
            Self::Overloaded => f.write_str("the store is at its in-flight limit"),
            Self::Fault(t) => write!(f, "the store faulted: {t}"),
        }
    }
}

impl std::error::Error for RecordFailure {}
