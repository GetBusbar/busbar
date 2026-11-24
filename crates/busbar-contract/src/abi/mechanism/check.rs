// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHARED ANSWER-VALIDATOR HELPERS: the one [`Fault`] and the field checks every kind's
//! answer validator uses.

/// The validator helpers' old path: their definitions live in [`crate::records::size_limits`].
/// This re-export goes when `abi/` does.
pub use crate::records::size_limits::{
    bits, code, fault, Fault, Rule, HARD_MAX_BYTES, SPAN_ABSENT,
};
