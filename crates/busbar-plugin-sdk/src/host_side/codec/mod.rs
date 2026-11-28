// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST'S HALF OF EVERY KIND'S RECORDS (one alphabet, one codec): every reader of the records a plugin answers
//! with, and every writer of the records core sends a plugin, one module per kind. Core calls these and maps what
//! they read onto its own types; it reads and writes no ABI byte itself. A reader answers what the bytes say
//! (borrowed where it can) and refuses exactly what the interface refuses; what core does with it is core's.

pub mod auth;
pub mod check;
pub mod export;
pub mod head;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod settled;
pub mod store;
pub mod transport;

/// Records the interface refuses: a reader that answers this carries no further detail, and the caller answers it
/// with its own refusal (core's R_INVALID, a Need's NeedErr::Invalid, a bad-records violation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the records are invalid")
    }
}

impl core::error::Error for Invalid {}

/// A refusal from a caller-supplied step (one that answers `Err(())`) is the same refusal.
impl From<()> for Invalid {
    fn from((): ()) -> Self {
        Invalid
    }
}
