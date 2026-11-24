// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind code and the names shared by every kind.
//!
//! These names are core's own. [`Outcome`] is defined here, moved out of the old plugin interface
//! folder `abi/` (`abi::mechanism::call` re-exports it); the others are still defined inside `abi/`
//! and move here when it goes (`K0-HOMES.md`). Nothing here is part of the plugin interface.

pub use crate::abi::mechanism::kind::{AUTH, EXPORT, PLANE, STORE};
pub use crate::abi::mechanism::{
    check, endpoint, extensions, rendering, KindCode, MECHANISM_VERSION,
};

/// What an op answered.
///
/// `Fault` is `0`, so an `out` nobody wrote — zeroed or left as the host's template — reads as a
/// fault, never as a safe default.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The plugin broke its contract (a caught panic, a malformed `out`). Never a safe default.
    Fault = 0,
    /// Done; `out` holds the answer.
    Ready = 1,
    /// Not ready: the plugin registered interest and will `wake` the ticket; the host re-invokes
    /// the same op with `FLAG_RESUME`.
    Pending = 2,
    /// The operation failed, as the kind defines failure. Distinct from any "no opinion" answer.
    Failed = 3,
    /// The plugin refused the operation (a gate, an undeclared need).
    Refused = 4,
}
